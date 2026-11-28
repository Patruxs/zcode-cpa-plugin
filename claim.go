package main

// Auto-claim ("weekend plan") — Go port of zcode-api src/claim/client.ts +
// src/claim/scheduler.ts. Enumerates claimable trial plans via the billing
// preview + marketing banner faces every poll interval, picks the configured
// (or highest-priority) plan and POSTs the claim with the JWT.
//
// Captcha note: the official client attaches Aliyun captcha verify headers to
// claims when the campaign gate is on. This plugin does not embed a captcha
// solver; when the gateway answers 3007 the scheduler reports it and cools
// down (claims still work whenever the server disables the captcha gate).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// claimablePlan mirrors ClaimablePlan (snake_case upstream).
type claimablePlan struct {
	PlanID       string           `json:"plan_id"`
	Name         string           `json:"name"`
	Description  string           `json:"description"`
	Priority     float64          `json:"priority"`
	Entitlements []map[string]any `json:"entitlements"`
	StartsAt     *int64           `json:"starts_at"`
	EndsAt       *int64           `json:"ends_at"`
	Source       string           `json:"source,omitempty"`
	CampaignID   string           `json:"campaign_id,omitempty"`
}

// claimOutcome mirrors ClaimOutcome.
type claimOutcome struct {
	OK            bool   `json:"ok"`
	PlanID        string `json:"plan_id"`
	StartsAt      *int64 `json:"starts_at,omitempty"`
	EndsAt        *int64 `json:"ends_at,omitempty"`
	FailureKind   string `json:"failure_kind,omitempty"`
	Code          any    `json:"code,omitempty"`
	Message       string `json:"message,omitempty"`
	FailureEndsAt *int64 `json:"failure_ends_at,omitempty"`
}

// classifyClaimCode mirrors $vt in the desktop bundle.
func classifyClaimCode(code int) string {
	switch code {
	case 1001:
		return "not_found"
	case 1002:
		return "unavailable"
	case 1003:
		return "already_claimed"
	case 1004:
		return "ineligible"
	case 1005:
		return "quota_exhausted"
	case 3001:
		return "invalid_request"
	case 3007:
		return "captcha"
	case 401:
		return "login_required"
	default:
		return "unknown"
	}
}

type claimClient struct {
	origin     string
	appVersion string
	platform   string
	deviceMid  string
	language   string
	jwt        string
	userID     string
	captchaOn  bool
	seq        uint64
	// ctx bounds every request and captcha solve of this client; the
	// scheduler cancels it on quiesce/shutdown. nil means Background.
	ctx context.Context
}

func (c *claimClient) context() context.Context {
	if c.ctx == nil {
		return context.Background()
	}
	return c.ctx
}

func newClaimClient(cfg *PluginConfig, cred *Credential) *claimClient {
	uid := ""
	jwt := ""
	if cred != nil {
		uid = strings.TrimSpace(cred.UserID)
		jwt = cred.JWT
	}
	if uid == "" && jwt != "" {
		if parts := strings.Split(jwt, "."); len(parts) >= 2 {
			if payload, err := decodeJWTPart(parts[1]); err == nil {
				if v, ok := payload["user_id"].(string); ok && strings.TrimSpace(v) != "" {
					uid = strings.TrimSpace(v)
				} else if v, ok := payload["sub"].(string); ok && strings.TrimSpace(v) != "" {
					uid = strings.TrimSpace(v)
				}
			}
		}
	}
	return &claimClient{
		origin:     strings.TrimRight(cfg.Claim.Origin, "/"),
		appVersion: cfg.AppVersion,
		platform:   hostPlatform(),
		deviceMid:  rt.deviceID(),
		language:   cfg.Claim.Language,
		jwt:        jwt,
		userID:     uid,
		captchaOn:  cfg.Captcha.enabled(),
	}
}

func (c *claimClient) baseBillingHeaders() [][2]string {
	headers := buildContextIdentityHeaders()
	if c.jwt != "" {
		headers = append(headers, [2]string{"Authorization", "Bearer " + c.jwt})
	}
	return headers
}

// warmAccount sends ZCode 4.0.0 activation events (app_launch, app_daily_active)
// mirroring Zcode2Api warm.go before enumerating/claiming plans.
func (c *claimClient) warmAccount() {
	if c.jwt == "" || c.deviceMid == "" {
		return
	}
	v := resolveIdentityValues()
	billingOS := defaultBillingOSVersion
	for _, element := range []string{"app_launch", "app_daily_active"} {
		body := mustJSON(map[string]any{
			"event_id":           newUUID(),
			"client_timezone":    orUnknown(v.clientTimezone),
			"client_language":    orUnknown(v.clientLanguage),
			"element_name":       element,
			"event_region":       "app",
			"event_type":         "view",
			"event_text":         "",
			"event_extra_detail": map[string]any{},
			"user_id":            c.userID,
			"screen_resolution":  "1920x1080",
			"app_version":        c.appVersion,
			"device_os_category": normalizeOsCategory(v.platform),
			"device_os_version":  billingOS,
			"device_mid":         c.deviceMid,
			"mac_id":             "",
			"marketing_params":   "{}",
		})
		headers := append(c.baseBillingHeaders(), [2]string{"Content-Type", "application/json"})
		c.request(http.MethodPost, "/api/v1/event/report", body, headers)
	}
}

func (c *claimClient) request(method, path string, body []byte, headers [][2]string) (int, []byte) {
	req, err := http.NewRequestWithContext(c.context(), method, c.origin+path, bytesReader(body))
	if err != nil {
		return 0, nil
	}
	for _, h := range headers {
		req.Header.Set(h[0], h[1])
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	return resp.StatusCode, readAllLimited(resp.Body, 2<<20)
}

func bytesReader(b []byte) *strings.Reader {
	return strings.NewReader(string(b))
}

// getPreviews: billing preview face with full ZCode 4.0.0 billing headers.
func (c *claimClient) getPreviews() ([]claimablePlan, int, string) {
	path := fmt.Sprintf("/api/v1/zcode-plan/billing/preview?app_version=%s&platform=%s", c.appVersion, c.platform)
	headers := c.baseBillingHeaders()
	status, raw := c.request(http.MethodGet, path, nil, headers)
	var env struct {
		Code *int            `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(raw, &env)
	if status < 200 || status >= 300 || (env.Code != nil && *env.Code != 0) || len(env.Data) == 0 {
		return nil, status, env.Msg
	}
	// code 0 with no data → no manual campaigns for this account.
	if string(env.Data) == "null" {
		return nil, status, ""
	}
	var data struct {
		Plans []claimablePlan `json:"plans"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return nil, status, "preview invalid shape"
	}
	out := make([]claimablePlan, 0, len(data.Plans))
	for _, p := range data.Plans {
		if strings.TrimSpace(p.PlanID) == "" {
			continue
		}
		p.Source = "preview"
		out = append(out, p)
	}
	return out, status, ""
}

// getMarketingPlans: banner face (wk-1030 shape). Never blocks enumeration.
func (c *claimClient) getMarketingPlans() []claimablePlan {
	if c.deviceMid == "" {
		return nil
	}
	seq := nextMarketingSeq(rt.deviceSt)
	path := fmt.Sprintf("/api/v1/marketing/touch?seq=%d", seq)
	headers := c.baseBillingHeaders()
	status, raw := c.request(http.MethodGet, path, nil, headers)
	if status < 200 || status >= 300 {
		return nil
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			Deliveries []json.RawMessage `json:"deliveries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Code != 0 {
		return nil
	}
	plans := make([]claimablePlan, 0)
	seen := map[string]struct{}{}
	for _, d := range env.Data.Deliveries {
		var delivery map[string]any
		if err := json.Unmarshal(d, &delivery); err != nil {
			continue
		}
		campaignID, _ := delivery["campaign_id"].(string)
		richPlans := []claimablePlan{}
		collectZcodePlans(delivery, &richPlans, 0)
		richByID := map[string]claimablePlan{}
		for _, p := range richPlans {
			richByID[p.PlanID] = p
		}
		for _, host := range []string{"banner", "popup"} {
			hostObj, _ := delivery[host].(map[string]any)
			if hostObj == nil {
				continue
			}
			buttons, _ := hostObj["buttons"].([]any)
			for _, braw := range buttons {
				button, _ := braw.(map[string]any)
				if button == nil {
					continue
				}
				action, _ := button["action"].(map[string]any)
				if action == nil {
					continue
				}
				if t, _ := action["type"].(string); t != "claim_zcode_plan" {
					continue
				}
				args, _ := action["args"].(map[string]any)
				planID, _ := args["plan_id"].(string)
				planID = strings.TrimSpace(planID)
				if planID == "" {
					continue
				}
				if _, dup := seen[planID]; dup {
					continue
				}
				plan, ok := richByID[planID]
				if !ok {
					plan = claimablePlan{PlanID: planID, Name: planID}
				}
				seen[planID] = struct{}{}
				plan.Source = "banner"
				plan.CampaignID = campaignID
				plans = append(plans, plan)
			}
		}
	}
	return plans
}

// collectZcodePlans gathers `zcode_plan` objects up to depth 4.
func collectZcodePlans(node any, out *[]claimablePlan, depth int) {
	if depth > 4 {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		if zp, ok := v["zcode_plan"].(map[string]any); ok {
			raw, _ := json.Marshal(zp)
			var plan claimablePlan
			if json.Unmarshal(raw, &plan) == nil && plan.PlanID != "" {
				*out = append(*out, plan)
			}
		}
		for _, child := range v {
			collectZcodePlans(child, out, depth+1)
		}
	case []any:
		for _, child := range v {
			collectZcodePlans(child, out, depth+1)
		}
	}
}

// listPlans merges both faces (preview first, banner appended), deduped.
func (c *claimClient) listPlans() []claimablePlan {
	preview, status, msg := c.getPreviews()
	if status == http.StatusNotFound {
		preview = nil // campaign endpoint not deployed — banner face carries it
	} else if status >= 400 && msg != "" {
		hostLog("warn", fmt.Sprintf("zcode claim: preview failed (HTTP %d): %s", status, msg), nil)
	}
	banner := c.getMarketingPlans()
	seen := map[string]struct{}{}
	merged := make([]claimablePlan, 0, len(preview)+len(banner))
	for _, p := range preview {
		if _, dup := seen[p.PlanID]; dup {
			continue
		}
		seen[p.PlanID] = struct{}{}
		merged = append(merged, p)
	}
	for _, p := range banner {
		if _, dup := seen[p.PlanID]; dup {
			continue
		}
		seen[p.PlanID] = struct{}{}
		merged = append(merged, p)
	}
	return merged
}

// claim POSTs /api/v1/zcode-plan/billing/claim (bundle header order).
// When the campaign captcha gate is active the verify headers ride along —
// acquired from the sidecar solver pool (mirrors the official client's
// claimManualPlan header order: Authorization, Content-Type,
// [captcha param, [captcha region]], X-ZCode-App-Version, X-Platform,
// X-Device-Mid).
func (c *claimClient) claim(planID string) claimOutcome {
	if c.jwt == "" {
		return claimOutcome{OK: false, PlanID: planID, FailureKind: "login_required", Code: 401, Message: "manual_claim_login_required"}
	}
	headers := append(c.baseBillingHeaders(), [2]string{"Content-Type", "application/json"})
	if c.captchaOn && captchaMgr.solverAvailable() {
		pairs, err := captchaMgr.captchaHeaderPairs(c.context(), captchaDefaultBudget)
		if err != nil {
			return claimOutcome{OK: false, PlanID: planID, FailureKind: "captcha", Code: 3007, Message: "captcha token acquisition failed: " + err.Error()}
		}
		headers = append(headers, pairs...)
	} else if c.captchaOn {
		// Gate handling enabled but no solver binary — mirror the upstream
		// getCaptchaToken throw: fail the claim attempt with a captcha
		// failure instead of sending a doomed captcha-less POST.
		if required, _ := captchaMgr.GateRequired(); required {
			return claimOutcome{OK: false, PlanID: planID, FailureKind: "captcha", Code: 3007,
				Message: "captcha gate active but no solver installed — install captcha-solver next to ~/.zcode-cpa-plugin/ or set captcha.solver_path"}
		}
	}
	status, raw := c.request(http.MethodPost, "/api/v1/zcode-plan/billing/claim", mustJSON(map[string]string{"plan_id": planID}), headers)
	var env struct {
		Code *int            `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(raw, &env)
	var data struct {
		Plan *struct {
			StartsAt *int64 `json:"starts_at"`
			EndsAt   *int64 `json:"ends_at"`
		} `json:"plan"`
	}
	if len(env.Data) > 0 {
		_ = json.Unmarshal(env.Data, &data)
	}
	bizCode := 0
	if env.Code != nil {
		bizCode = *env.Code
	}
	if status >= 200 && status < 300 && bizCode == 0 && data.Plan != nil {
		return claimOutcome{OK: true, PlanID: planID, StartsAt: data.Plan.StartsAt, EndsAt: data.Plan.EndsAt}
	}
	code := bizCode
	if bizCode == 0 && status >= 400 {
		code = status
	}
	message := env.Msg
	if message == "" {
		message = fmt.Sprintf("HTTP %d", status)
	}
	out := claimOutcome{OK: false, PlanID: planID, FailureKind: classifyClaimCode(code), Code: code, Message: message}
	if data.Plan != nil && data.Plan.EndsAt != nil {
		out.FailureEndsAt = data.Plan.EndsAt
	}
	return out
}

// ---------------------------------------------------------------------------
// Scheduler.
// ---------------------------------------------------------------------------

type claimController struct {
	mu          sync.Mutex
	ctx         context.Context // canceled by stop(); nil in unit tests
	cancel      context.CancelFunc
	done        chan struct{}        // closed when loop() returns
	holds       map[string]time.Time // credential key → hold until
	lastResults map[string]string    // credential key → last human-readable result
	warmedDay   map[string]string    // credential key → UTC YYYY-MM-DD last warmed
}

func startClaimScheduler(cfg *PluginConfig) *claimController {
	ctx, cancel := context.WithCancel(context.Background())
	ctl := &claimController{
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		holds:       map[string]time.Time{},
		lastResults: map[string]string{},
		warmedDay:   map[string]string{},
	}
	go ctl.loop(cfg)
	return ctl
}

// claimStopWait bounds how long stop() blocks the host waiting for an
// in-flight tick to observe cancellation.
const claimStopWait = 5 * time.Second

// stop cancels the scheduler — aborting in-flight claim HTTP requests and
// captcha solves — and waits (bounded) for the loop goroutine to exit.
func (c *claimController) stop() {
	if c.cancel != nil {
		c.cancel()
	}
	if c.done == nil {
		return
	}
	select {
	case <-c.done:
	case <-time.After(claimStopWait):
		hostLog("warn", "zcode claim: scheduler did not stop within "+claimStopWait.String(), nil)
	}
}

func (c *claimController) context() context.Context {
	if c.ctx == nil {
		return context.Background()
	}
	return c.ctx
}

func (c *claimController) loop(cfg *PluginConfig) {
	defer close(c.done)
	ctx := c.context()
	interval := time.Duration(cfg.Claim.PollIntervalMin) * time.Minute
	cooldown := time.Duration(cfg.Claim.CooldownMin) * time.Minute
	// First tick shortly after start so users see claim activity immediately.
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		c.tick(cfg, cooldown)
		timer.Reset(interval)
	}
}

// credentialKey identifies a credential within the scheduler.
func credentialKey(c *Credential) string {
	return c.Type + "/" + c.APIKey
}

func (c *claimController) tick(cfg *PluginConfig, cooldown time.Duration) {
	for _, cred := range rt.credentialsSnapshot() {
		if cred.JWT == "" {
			continue
		}
		if c.context().Err() != nil {
			return
		}
		key := credentialKey(cred)
		c.mu.Lock()
		hold, onHold := c.holds[key]
		c.mu.Unlock()
		if onHold && time.Now().Before(hold) {
			continue
		}

		client := newClaimClient(cfg, cred)
		client.ctx = c.ctx
		today := time.Now().UTC().Format("2006-01-02")
		c.mu.Lock()
		if c.warmedDay == nil {
			c.warmedDay = map[string]string{}
		}
		needWarm := c.warmedDay[key] != today
		if needWarm {
			c.warmedDay[key] = today
		}
		c.mu.Unlock()
		if needWarm {
			client.warmAccount()
		}
		plans := client.listPlans()
		if c.context().Err() != nil {
			return // stopped mid-tick: results of canceled requests are meaningless
		}
		if len(plans) == 0 {
			c.note(key, "no claimable plans")
			continue
		}
		plan := pickPlan(plans, cfg.Claim.PlanID)
		out := client.claim(plan.PlanID)
		if c.context().Err() != nil {
			return
		}
		switch {
		case out.OK:
			c.note(key, fmt.Sprintf("claimed %s (%s)", plan.PlanID, plan.Name))
			if out.EndsAt != nil {
				c.hold(key, time.Unix(*out.EndsAt, 0))
			}
		case out.FailureKind == "already_claimed":
			c.note(key, fmt.Sprintf("plan %s already claimed", plan.PlanID))
			if out.FailureEndsAt != nil {
				c.hold(key, time.Unix(*out.FailureEndsAt, 0))
			} else {
				c.hold(key, time.Now().Add(cooldown))
			}
		case out.FailureKind == "quota_exhausted":
			c.note(key, fmt.Sprintf("plan %s quota exhausted: %s", plan.PlanID, out.Message))
			if out.FailureEndsAt != nil {
				until := time.Unix(*out.FailureEndsAt, 0)
				if time.Until(until) > 24*time.Hour {
					until = time.Now().Add(24 * time.Hour)
				}
				c.hold(key, until)
			} else {
				c.hold(key, time.Now().Add(cooldown))
			}
		case out.FailureKind == "login_required":
			// JWT died — stop claiming for this credential until refresh.
			c.hold(key, time.Now().Add(time.Hour))
			c.note(key, "login_required: "+out.Message)
		case out.FailureKind == "captcha":
			c.note(key, fmt.Sprintf("plan %s blocked by captcha gate (3007): %s — the plugin does not solve Aliyun captcha; claim will retry after cooldown", plan.PlanID, out.Message))
			c.hold(key, time.Now().Add(cooldown))
		default:
			c.note(key, fmt.Sprintf("claim %s failed (%s/%v): %s", plan.PlanID, out.FailureKind, out.Code, out.Message))
			c.hold(key, time.Now().Add(cooldown))
		}
	}
}

func pickPlan(plans []claimablePlan, planID string) claimablePlan {
	if planID != "" {
		for _, p := range plans {
			if p.PlanID == planID {
				return p
			}
		}
	}
	best := plans[0]
	for _, p := range plans[1:] {
		if p.Priority > best.Priority {
			best = p
		}
	}
	return best
}

func (c *claimController) hold(key string, until time.Time) {
	c.mu.Lock()
	c.holds[key] = until
	c.mu.Unlock()
}

// note records the latest scheduler outcome; it only LOGS when the message
// changes, so the steady-state tick ("no claimable plans", holds) does not
// spam the CPA log every poll interval.
func (c *claimController) note(key, message string) {
	c.mu.Lock()
	previous, seen := c.lastResults[key]
	c.lastResults[key] = message
	c.mu.Unlock()
	if seen && previous == message {
		return
	}
	hostLog("info", "zcode claim: "+message, map[string]any{"credential": key})
}
