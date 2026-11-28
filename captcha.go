package main

// Captcha plane — the Aliyun Captcha V3 gate on the start-plan LLM plane and
// the claim plane. The solver itself is the proven zcode-api happy-dom
// implementation, shipped as a standalone sidecar binary compiled with
// `bun build --compile` (captcha-sidecar/main.ts → captcha-solver); this file
// spawns it, pools the verify params (TTL ≈ 95 s upstream semantics) and
// tracks the campaign gate from zcode.z.ai client configs.
//
// Gate semantics (mirror src/proxy/captcha.ts):
//   - config missing / fetch failed          → last-good config keeps serving
//   - config enabled:false or partial fields → captcha DISABLED (no headers)
//   - config active with region/prefix/scene → captcha REQUIRED
// A captcha-less start-plan request is answered with a bare 502 upstream, so
// acquisition failures surface as errors, never as silent unsigned sends.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	captchaConfigsAPI    = "https://zcode.z.ai/api/v1/client/configs"
	captchaConfigTTL     = time.Hour
	captchaHeaderParam   = "X-Aliyun-Captcha-Verify-Param"
	captchaHeaderRegion  = "X-Aliyun-Captcha-Verify-Region"
	captchaTokenTTL      = 90 * time.Second
	captchaDefaultBudget = 45 * time.Second
)

// captchaGateConfig mirrors FetchedCaptchaConfig.
type captchaGateConfig struct {
	Enabled          bool   `json:"enabled"`
	Region           string `json:"region"`
	Prefix           string `json:"prefix"`
	SceneID          string `json:"sceneId"`
	SkipModelRequest bool   `json:"skip_model_request"`
}

// captchaManager owns the gate snapshot + the verify-param pool.
type captchaManager struct {
	mu         sync.Mutex
	appVersion string
	solverPath string
	timeoutMs  int
	poolSize   int
	cfg        *captchaGateConfig
	cfgExpires time.Time
	lastGood   *captchaGateConfig
	tokens     []captchaToken
	solving    int
	// cancel stops the refill loop and kills its in-flight solver; nil when
	// the manager is not running.
	cancel    context.CancelFunc
	deviceMid string
}

type captchaToken struct {
	Param   string
	Region  string
	Expires time.Time
}

var captchaMgr = &captchaManager{}

func (m *captchaManager) start(appVersion string) {
	m.mu.Lock()
	m.appVersion = appVersion
	cfg := rt.config().Captcha
	m.solverPath = resolveSolverPath(cfg.SolverPath)
	if cfg.TimeoutMs > 0 {
		m.timeoutMs = cfg.TimeoutMs
	} else {
		m.timeoutMs = int(captchaDefaultBudget / time.Millisecond)
	}
	if cfg.PoolSize > 0 {
		m.poolSize = cfg.PoolSize
	} else {
		m.poolSize = 3
	}
	m.deviceMid = rt.deviceID()
	if m.cancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		m.cancel = cancel
		go m.refillLoop(ctx)
	}
	m.mu.Unlock()
}

// stop halts the refill loop, kills a solver it is running and drops pooled
// tokens. The host never unmaps a c-shared Go plugin, so without this the loop
// of a retired plugin version keeps spawning the solver inside the host.
func (m *captchaManager) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel == nil {
		return
	}
	m.cancel()
	m.cancel = nil
	m.tokens = nil
}

func (m *captchaManager) isRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cancel != nil
}

func (m *captchaManager) setConfig(cfg *PluginConfig) {
	m.mu.Lock()
	if cfg != nil {
		m.solverPath = resolveSolverPath(cfg.Captcha.SolverPath)
		if cfg.Captcha.TimeoutMs > 0 {
			m.timeoutMs = cfg.Captcha.TimeoutMs
		}
		if cfg.Captcha.PoolSize > 0 {
			m.poolSize = cfg.Captcha.PoolSize
		}
	}
	m.mu.Unlock()
}

// resolveSolverPath finds the sidecar binary: explicit config path →
// ~/.zcode-cpa-plugin/captcha-solver → PATH lookup.
func resolveSolverPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	home, err := os.UserHomeDir()
	if err == nil {
		candidate := filepath.Join(home, ".zcode-cpa-plugin", "captcha-solver")
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return candidate
		}
	}
	if looked, err := exec.LookPath("captcha-solver"); err == nil {
		return looked
	}
	return ""
}

// fetchGate refreshes the campaign gate snapshot (1 h TTL, last-good fallback).
func (m *captchaManager) fetchGate() *captchaGateConfig {
	m.mu.Lock()
	if m.cfg != nil && time.Now().Before(m.cfgExpires) {
		cfg := m.cfg
		m.mu.Unlock()
		return cfg
	}
	appVersion := m.appVersion
	m.mu.Unlock()

	req, err := http.NewRequest(http.MethodGet, captchaConfigsAPI+"?app_version="+appVersion+"&platform="+hostPlatform(), nil)
	if err != nil {
		return m.lastGoodGate()
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return m.lastGoodGate()
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	if resp.StatusCode != http.StatusOK {
		return m.lastGoodGate()
	}
	var env struct {
		Data struct {
			Configs struct {
				Captcha captchaGateConfig `json:"captcha"`
			} `json:"configs"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return m.lastGoodGate()
	}
	cfg := &env.Data.Configs.Captcha
	m.mu.Lock()
	m.cfg = cfg
	m.cfgExpires = time.Now().Add(captchaConfigTTL)
	if cfg.Enabled && cfg.Region != "" && cfg.Prefix != "" && cfg.SceneID != "" {
		m.lastGood = cfg
	}
	m.mu.Unlock()
	return cfg
}

func (m *captchaManager) lastGoodGate() *captchaGateConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg != nil && time.Now().Before(m.cfgExpires) {
		return m.cfg
	}
	return m.lastGood
}

// GateRequired reports whether the captcha gate is active for the current
// campaign, and the region to attach to verify headers (used by claim).
func (m *captchaManager) GateRequired() (bool, string) {
	cfg := m.fetchGate()
	if cfg == nil {
		// No config history at all — treat as required (fail-closed for the
		// start-plan plane: a captcha-less send answers with a bare 502).
		return true, ""
	}
	if !cfg.Enabled || cfg.Region == "" || cfg.Prefix == "" || cfg.SceneID == "" {
		return false, ""
	}
	return true, cfg.Region
}

// GateRequiredForChat mirrors ZCode 4.0.0 skip_model_request: when the server
// sets skip_model_request=true, chat requests carry no captcha headers while
// claim still uses GateRequired().
func (m *captchaManager) GateRequiredForChat() (bool, string) {
	cfg := m.fetchGate()
	if cfg == nil {
		return true, ""
	}
	if !cfg.Enabled || cfg.SkipModelRequest || cfg.Region == "" || cfg.Prefix == "" || cfg.SceneID == "" {
		return false, ""
	}
	return true, cfg.Region
}

// solveCaptcha spawns the sidecar once and parses its JSON verdict. The
// process is killed when ctx ends, so no solver outlives its caller.
func (m *captchaManager) solveCaptcha(ctx context.Context) (*captchaToken, error) {
	m.mu.Lock()
	solver := m.solverPath
	appVersion := m.appVersion
	timeoutMs := m.timeoutMs
	deviceMid := m.deviceMid
	m.solving++
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.solving--
		m.mu.Unlock()
	}()
	if solver == "" {
		return nil, fmt.Errorf("captcha solver binary not found (install captcha-solver or set captcha.solver_path)")
	}
	input := map[string]any{
		"app_version": appVersion,
		"timeout_ms":  timeoutMs,
	}
	if deviceMid != "" {
		input["device_mid"] = deviceMid
	}
	cmd := exec.CommandContext(ctx, solver)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(string(mustJSON(input)))
	cmd.Env = append(os.Environ(), "ZCODE_IDENTITY_DEVICE_MID="+deviceMid)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("captcha solver failed: %s", truncate(strings.TrimSpace(string(ee.Stderr)), 200))
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("captcha solver canceled: %w", ctx.Err())
		}
		return nil, fmt.Errorf("captcha solver failed: %w", err)
	}
	var verdict struct {
		OK          bool   `json:"ok"`
		VerifyParam string `json:"verify_param"`
		Region      string `json:"region"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(out, &verdict); err != nil {
		return nil, fmt.Errorf("captcha solver returned invalid JSON")
	}
	if !verdict.OK || verdict.VerifyParam == "" {
		return nil, fmt.Errorf("captcha solve failed: %s", verdict.Error)
	}
	return &captchaToken{Param: verdict.VerifyParam, Region: verdict.Region, Expires: time.Now().Add(captchaTokenTTL)}, nil
}

// poolTake pops a live token, refilling synchronously when empty (bounded by
// the solver timeout).
func (m *captchaManager) poolTake(ctx context.Context) (*captchaToken, error) {
	m.mu.Lock()
	now := time.Now()
	for i, t := range m.tokens {
		if t.Expires.After(now) {
			m.tokens = append(m.tokens[:i], m.tokens[i+1:]...)
			m.mu.Unlock()
			return &t, nil
		}
	}
	m.mu.Unlock()
	return m.solveCaptcha(ctx)
}

// refillLoop keeps the pool at target size in the background.
func (m *captchaManager) refillLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		m.mu.Lock()
		live := 0
		now := time.Now()
		kept := m.tokens[:0]
		for _, t := range m.tokens {
			if t.Expires.After(now) {
				kept = append(kept, t)
				live++
			}
		}
		m.tokens = kept
		need := m.poolSize - live - m.solving
		solver := m.solverPath
		m.mu.Unlock()
		if need <= 0 || solver == "" {
			continue
		}
		if reqChat, _ := m.GateRequiredForChat(); !reqChat {
			continue
		}
		if tok, err := m.solveCaptcha(ctx); err == nil && ctx.Err() == nil {
			m.mu.Lock()
			m.tokens = append(m.tokens, *tok)
			m.mu.Unlock()
		}
	}
}

// Acquire returns a verify param within the given budget, or an error. The
// solve is bound to ctx and the budget: whichever ends first kills the solver.
func (m *captchaManager) Acquire(ctx context.Context, budget time.Duration) (string, string, error) {
	if budget <= 0 {
		budget = captchaDefaultBudget
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	type result struct {
		tok *captchaToken
		err error
	}
	done := make(chan result, 1)
	go func() {
		tok, err := m.poolTake(ctx)
		done <- result{tok, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return "", "", r.err
		}
		return r.tok.Param, r.tok.Region, nil
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", "", fmt.Errorf("captcha acquisition exceeded %v budget", budget)
		}
		return "", "", fmt.Errorf("captcha acquisition canceled: %w", ctx.Err())
	}
}

// captchaHeaderPairs builds the two verify headers when the gate is active (claim / forced retry).
func (m *captchaManager) captchaHeaderPairs(ctx context.Context, budget time.Duration) ([][2]string, error) {
	required, region := m.GateRequired()
	hostLog("info", fmt.Sprintf("zcode captcha: gate required=%v region=%q solver=%v", required, region, m.solverAvailable()), nil)
	if !required {
		return nil, nil
	}
	return m.acquireHeaderPairs(ctx, budget, region)
}

// captchaHeaderPairsForChat skips captcha acquisition when skip_model_request=true.
func (m *captchaManager) captchaHeaderPairsForChat(ctx context.Context, budget time.Duration) ([][2]string, error) {
	required, region := m.GateRequiredForChat()
	if !required {
		return nil, nil
	}
	hostLog("info", fmt.Sprintf("zcode captcha: chat gate required=%v region=%q solver=%v", required, region, m.solverAvailable()), nil)
	return m.acquireHeaderPairs(ctx, budget, region)
}

func (m *captchaManager) acquireHeaderPairs(ctx context.Context, budget time.Duration, region string) ([][2]string, error) {
	param, tokRegion, err := m.Acquire(ctx, budget)
	if err != nil {
		return nil, err
	}
	if region != "" {
		tokRegion = region
	}
	pairs := [][2]string{{captchaHeaderParam, param}}
	if tokRegion != "" {
		pairs = append(pairs, [2]string{captchaHeaderRegion, tokRegion})
	}
	return pairs, nil
}

// isCaptchaChallenge mirrors captcha-retry.ts challenge detection: the verify
// header on a non-2xx, or in-body biz code 3007.
func isCaptchaChallenge(status int, headers map[string][]string, body []byte) bool {
	if status >= 200 && status < 300 {
		return false
	}
	for k, vs := range headers {
		if strings.EqualFold(k, "x-aliyun-captcha-verify-param") {
			for _, v := range vs {
				if strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
	}
	if biz, ok := extractBizCode(body); ok && biz == 3007 {
		return true
	}
	return false
}

// solverAvailable reports whether the sidecar binary was found.
func (m *captchaManager) solverAvailable() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.solverPath != ""
}
