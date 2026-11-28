package main

// Plugin configuration (config.yaml → plugins.configs.zcode.*). The whole raw
// YAML subtree is re-serialized by the host and handed to plugin.register as
// config_yaml; we parse the keys we know and keep everything else verbatim.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// PluginConfig mirrors the zcode-api config surface that matters here.
type PluginConfig struct {
	// Plan selects the upstream plane: "coding-plan" (api.z.ai / open.bigmodel.cn
	// anthropic endpoints, apiKey.secret) or "start-plan" (zcode.z.ai gateway,
	// JWT auth, claimed trial plans like the weekend package).
	Plan string `json:"plan" yaml:"plan"`

	// AppVersion pins the ZCode desktop client version the plugin impersonates
	// (identity headers + signing + claim). Default "4.0.0", the fingerprint
	// D3-vin/Zcode2Api aligns with.
	AppVersion string `json:"app_version" yaml:"app_version"`

	// RefererOrigin default https://zcode.z.ai.
	RefererOrigin string `json:"referer_origin" yaml:"referer_origin"`

	// SourceTitle default "electron" (X-Title: "Z Code@electron").
	SourceTitle string `json:"source_title" yaml:"source_title"`

	// ReleaseChannel default "production".
	ReleaseChannel string `json:"release_channel" yaml:"release_channel"`

	// DeviceMid: stable UUIDv4 for X-Device-Mid / marketing touch. Empty →
	// persisted per-machine state file (see deviceState).
	DeviceMid string `json:"device_mid" yaml:"device_mid"`

	// LoginProviders limits the OAuth login entries shown in the management
	// panel. Default (empty) = both ["zai", "zai-cn"]. Values are normalized;
	// unknown entries are ignored. ParseAuth still accepts credential files of
	// every supported type regardless of this list.
	LoginProviders []string `json:"login_providers,omitempty" yaml:"login_providers,omitempty"`

	// Claim block — auto claim of trial/weekend plans (start-plan quota).
	Claim ClaimConfig `json:"claim" yaml:"claim"`

	// ClientSigning — toggle the V4 request signing (default on; coding-plan
	// plane only, exactly like the official client).
	ClientSigning *bool `json:"client_signing,omitempty" yaml:"client_signing,omitempty"`

	// Captcha — Aliyun captcha gate handling for the start-plan / claim
	// planes (solver sidecar + token pool).
	Captcha CaptchaConfig `json:"captcha" yaml:"captcha"`
}

// CaptchaConfig configures the sidecar-based Aliyun captcha solver.
type CaptchaConfig struct {
	// Enabled master-switches captcha handling (default true). When false the
	// plugin never acquires tokens and never attaches verify headers.
	Enabled *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// SolverPath overrides the sidecar binary location (default: search
	// ~/.zcode-cpa-plugin/captcha-solver, then PATH).
	SolverPath string `json:"solver_path,omitempty" yaml:"solver_path"`
	// TimeoutMs bounds one solve (default 45000).
	TimeoutMs int `json:"timeout_ms,omitempty" yaml:"timeout_ms,omitempty"`
	// PoolSize is the background refill target (default 3).
	PoolSize int `json:"pool_size,omitempty" yaml:"pool_size,omitempty"`
}

func (c *CaptchaConfig) enabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

type ClaimConfig struct {
	Enabled            *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Origin             string `json:"origin,omitempty" yaml:"origin,omitempty"`
	PollIntervalMin    int    `json:"poll_interval_minutes,omitempty" yaml:"poll_interval_minutes,omitempty"`
	CooldownMin        int    `json:"cooldown_minutes,omitempty" yaml:"cooldown_minutes,omitempty"`
	PlanID             string `json:"plan_id,omitempty" yaml:"plan_id,omitempty"`
	Language           string `json:"language,omitempty" yaml:"language,omitempty"`
	IncludeCodingQuota bool   `json:"include_coding_quota,omitempty" yaml:"include_coding_quota,omitempty"`
}

func (c *PluginConfig) normalized() *PluginConfig {
	out := *c
	if out.Plan != "start-plan" && out.Plan != "start_plan" {
		out.Plan = "coding-plan"
	}
	if out.Plan == "start_plan" {
		out.Plan = "start-plan"
	}
	if strings.TrimSpace(out.AppVersion) == "" {
		out.AppVersion = "4.0.0"
	}
	if strings.TrimSpace(out.RefererOrigin) == "" {
		out.RefererOrigin = "https://zcode.z.ai"
	}
	if strings.TrimSpace(out.SourceTitle) == "" {
		out.SourceTitle = "electron"
	}
	if strings.TrimSpace(out.ReleaseChannel) == "" {
		out.ReleaseChannel = "production"
	}
	if out.Claim.Origin == "" {
		out.Claim.Origin = "https://zcode.z.ai"
	}
	if out.Claim.PollIntervalMin <= 0 {
		out.Claim.PollIntervalMin = 5
	}
	if out.Claim.CooldownMin <= 0 {
		out.Claim.CooldownMin = 10
	}
	if out.Claim.Language == "" {
		out.Claim.Language = "en-US"
	}
	if out.ClientSigning == nil {
		enabled := true
		out.ClientSigning = &enabled
	}
	if out.Captcha.TimeoutMs <= 0 {
		out.Captcha.TimeoutMs = 45000
	}
	if out.Captcha.PoolSize <= 0 {
		out.Captcha.PoolSize = 3
	}
	return &out
}

func (c *ClaimConfig) enabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// parsePluginConfig decodes the raw config_yaml subtree (see
// internal/pluginhost/config.go runtimeConfigYAML — the host re-serializes the
// plugins.configs.zcode node as YAML text). Keys are snake_case, one level
// deep plus the claim map.
func parsePluginConfig(configYAML []byte) *PluginConfig {
	cfg := &PluginConfig{}
	if len(configYAML) == 0 {
		return cfg.normalized()
	}
	if err := yaml.Unmarshal(configYAML, cfg); err != nil {
		hostLog("warn", "zcode plugin: failed to parse config_yaml: "+err.Error(), nil)
	}
	return cfg.normalized()
}

// ---------------------------------------------------------------------------
// Machine-local persisted state (device mid). Lives outside the CPA auth dir
// so the credential watcher never sees it.
// ---------------------------------------------------------------------------

type deviceState struct {
	DeviceMid      string `json:"device_mid"`
	MarketingSeq   uint64 `json:"marketing_seq"`
	IdentityCookie string `json:"identity_cookie"`
}

var stateMu sync.Mutex

func stateFilePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "zcode-cpa-plugin-state.json")
	}
	return filepath.Join(home, ".zcode-cpa-plugin", "state.json")
}

func loadDeviceState() *deviceState {
	stateMu.Lock()
	defer stateMu.Unlock()
	raw, err := os.ReadFile(stateFilePath())
	if err != nil || len(raw) == 0 {
		return &deviceState{}
	}
	st := &deviceState{}
	if err := json.Unmarshal(raw, st); err != nil {
		return &deviceState{}
	}
	return st
}

func saveDeviceState(st *deviceState) {
	stateMu.Lock()
	defer stateMu.Unlock()
	path := stateFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// nextMarketingSeq returns the monotonically increasing marketing/touch seq.
func nextMarketingSeq(st *deviceState) uint64 {
	st.MarketingSeq++
	seq := st.MarketingSeq
	go saveDeviceState(st)
	return seq
}
