package main

// Runtime state: parsed plugin config, the credential cache (fed by
// auth.parse + successful logins), the signing manager and the claim
// scheduler. The plugin is one process-lifetime singleton, like the
// zcode-api ProxyState.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	pluginName      = "zcode"
	pluginVersion   = "0.1.0"
	pluginAuthor    = "zcode-cpa-plugin"
	pluginRepo      = "https://github.com/TriDefender/zcode-api"
	executorID      = "zcode"
	identifierZai   = "zai"
	identifierZaiCn = "zai-cn"
)

// providerFamily folds a login identifier into its downstream credential
// family — zcode-api providers.ts credentialFamily(): zai→zai, zai_cn→bigmodel.
func providerFamily(provider string) string {
	if provider == identifierZai {
		return "zai"
	}
	return "bigmodel"
}

// isValidProviderID accepts zai / zai_cn / bigmodel (bigmodel folds to zai_cn).
func normalizeProviderID(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "zai":
		return identifierZai
	case "zai_cn", "zai-cn", "bigmodel":
		return identifierZaiCn
	default:
		return strings.ToLower(strings.TrimSpace(provider))
	}
}

// ---------------------------------------------------------------------------
// Credential record — the plugin-owned persisted auth JSON (StorageJSON).
// ---------------------------------------------------------------------------

// Credential is the StorageJSON shape of every auth file this plugin owns.
type Credential struct {
	Type string `json:"type"` // provider identifier: zai | zai_cn
	// Provider duplicates Type for readability by external tools.
	Provider string `json:"provider,omitempty"`
	// APIKey: zai → raw key id; zai_cn → "id.secret" (fullKey, resolver
	// fullKey semantics) or bare id when the copy endpoint failed.
	APIKey string `json:"api_key,omitempty"`
	// Secret: zai only (requireSecretKey=true); empty for zai_cn.
	Secret string `json:"secret,omitempty"`
	// JWT is the zcode.z.ai start-plan token (data.token from the poll).
	JWT string `json:"jwt,omitempty"`
	// OAuthAccessToken is the raw provider OAuth token; zai_cn stores the
	// LINKED BigModel token here (project JWT mint + bigmodel.biz chain).
	OAuthAccessToken string `json:"oauth_access_token,omitempty"`
	// CustomerID (zai_cn poll payload data.bigmodel.customer_id).
	CustomerID string `json:"customer_id,omitempty"`
	UserID     string `json:"user_id,omitempty"`
	Email      string `json:"email,omitempty"`
	Label      string `json:"label,omitempty"`
	// Plan override: "coding-plan" | "start-plan"; empty → plugin config.
	Plan string `json:"plan,omitempty"`
	// CreatedAt / LastRefresh bookkeeping.
	CreatedAt   string `json:"created_at,omitempty"`
	LastRefresh string `json:"last_refresh,omitempty"`
}

// credentialString is the wire credential: "{apiKey}.{secret}" or bare key.
func (c *Credential) credentialString() string {
	if c.Secret != "" {
		return c.APIKey + "." + c.Secret
	}
	return c.APIKey
}

// planType resolves the effective plan for this credential.
func (c *Credential) planType(defaultPlan string) string {
	if c.Plan == "start-plan" || c.Plan == "coding-plan" {
		return c.Plan
	}
	return defaultPlan
}

func parseCredential(raw []byte) (*Credential, error) {
	cred := &Credential{}
	if err := json.Unmarshal(raw, cred); err != nil {
		return nil, err
	}
	cred.Type = normalizeProviderID(cred.Type)
	if cred.Provider != "" {
		cred.Type = normalizeProviderID(cred.Provider)
	}
	if cred.Type != identifierZai && cred.Type != identifierZaiCn {
		return nil, fmt.Errorf("unsupported zcode provider %q", cred.Type)
	}
	return cred, nil
}

func (c *Credential) storageJSON() []byte {
	c.Provider = c.Type
	raw, _ := json.Marshal(c)
	return raw
}

// ---------------------------------------------------------------------------
// Runtime singleton.
// ---------------------------------------------------------------------------

type pluginRuntime struct {
	mu        sync.Mutex
	cfg       *PluginConfig
	creds     map[string]*Credential // key: provider "/" + apiKey
	signer    *signingManager
	claimCtl  *claimController
	started   bool
	deviceSt  *deviceState
	deviceMid string
}

var rt = &pluginRuntime{creds: map[string]*Credential{}}

func (r *pluginRuntime) config() *PluginConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg == nil {
		r.cfg = (&PluginConfig{}).normalized()
	}
	return r.cfg
}

func (r *pluginRuntime) setConfig(cfg *PluginConfig) {
	r.mu.Lock()
	r.cfg = cfg
	signingEnabled := *cfg.ClientSigning
	r.mu.Unlock()
	if r.signer != nil {
		r.signer.setEnabled(signingEnabled)
	}
	captchaMgr.setConfig(cfg)
}

func (r *pluginRuntime) ensureStarted(cfg *PluginConfig) {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return
	}
	r.started = true
	r.cfg = cfg
	r.deviceSt = loadDeviceState()
	r.deviceMid = strings.TrimSpace(cfg.DeviceMid)
	if r.deviceMid == "" && r.deviceSt.DeviceMid != "" {
		r.deviceMid = r.deviceSt.DeviceMid
	}
	if r.deviceMid == "" || !uuidRe.MatchString(r.deviceMid) {
		r.deviceMid = newUUID()
	}
	r.deviceSt.DeviceMid = r.deviceMid
	r.signer = newSigningManager(*cfg.ClientSigning, cfg.AppVersion)
	r.mu.Unlock()
	captchaMgr.start(cfg.AppVersion)
	captchaMgr.setConfig(cfg)
	saveDeviceState(r.deviceSt)
	if cfg.Claim.enabled() {
		ctl := startClaimScheduler(cfg)
		r.mu.Lock()
		r.claimCtl = ctl
		r.mu.Unlock()
	}
}

// stopBackgroundWork stops everything the plugin runs on its own — the claim
// scheduler (with its in-flight HTTP requests and captcha solve) and the
// captcha refill loop (with its solver process) — and marks the runtime
// stopped so a later plugin.register/reconfigure (host rollback, re-enable)
// starts it again. Request-driven work already in flight is left to finish.
//
// The host never dlcloses a Go c-shared plugin: on hot replacement the old
// image is only sent plugin.quiesce and stays resident until the plugin is
// disabled or CPA exits. Anything not stopped here keeps running next to the
// new version.
func stopBackgroundWork() {
	rt.mu.Lock()
	ctl := rt.claimCtl
	rt.claimCtl = nil
	rt.started = false
	rt.mu.Unlock()
	if ctl != nil {
		ctl.stop()
	}
	captchaMgr.stop()
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
}

// quiesceRuntime handles plugin.quiesce: the host is about to swap in a new
// build and will route new requests there.
func quiesceRuntime() {
	stopBackgroundWork()
}

// shutdownRuntime handles plugin.shutdown / the C shutdown hook. The image
// stays mapped afterwards, so also hand its heap back to the OS.
func shutdownRuntime() {
	stopBackgroundWork()
	debug.FreeOSMemory()
}

// upsertCredential caches a credential for the claim scheduler and returns
// whether it is new.
func (r *pluginRuntime) upsertCredential(cred *Credential) {
	if cred == nil || cred.Type == "" {
		return
	}
	r.mu.Lock()
	r.creds[cred.Type+"/"+cred.APIKey] = cred
	r.mu.Unlock()
}

func (r *pluginRuntime) credentialsSnapshot() []*Credential {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Credential, 0, len(r.creds))
	for _, c := range r.creds {
		cp := *c
		out = append(out, &cp)
	}
	return out
}

func (r *pluginRuntime) deviceID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.deviceMid
}

func (r *pluginRuntime) signerFor() *signingManager {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.signer
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> (uint(i%8) * 8))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return strings.ToLower(h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32])
}

func randomHex(byteCount int) string {
	b := make([]byte, byteCount)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// plugin.register / plugin.reconfigure response.
// ---------------------------------------------------------------------------

// rpcLifecycleEnvelope mirrors internal/pluginhost rpcLifecycleRequest — the
// host wraps plugin.register/reconfigure payloads in a JSON envelope with the
// base64-encoded YAML subtree in config_yaml.
type rpcLifecycleEnvelope struct {
	ConfigYAML []byte `json:"config_yaml"`
}

func pluginRegistration(request []byte, start bool) registration {
	var env rpcLifecycleEnvelope
	_ = json.Unmarshal(request, &env)
	cfg := parsePluginConfig(env.ConfigYAML)
	if start {
		rt.ensureStarted(cfg)
	} else {
		rt.setConfig(cfg)
		rt.ensureStarted(cfg)
	}
	hostLog("info", "zcode plugin registered (plan="+cfg.Plan+", claim on="+fmt.Sprint(cfg.Claim.enabled())+")", nil)
	return buildRegistration(cfg)
}

type registration struct {
	SchemaVersion uint32                 `json:"schema_version"`
	Metadata      pluginapi.Metadata     `json:"metadata"`
	Capabilities  registrationCapability `json:"capabilities"`
}

type registrationCapability struct {
	ModelRegistrar        bool                         `json:"model_registrar"`
	ModelProvider         bool                         `json:"model_provider"`
	AuthProvider          bool                         `json:"auth_provider"`
	Executor              bool                         `json:"executor"`
	ExecutorModelScope    pluginapi.ExecutorModelScope `json:"executor_model_scope"`
	ExecutorInputFormats  []string                     `json:"executor_input_formats,omitempty"`
	ExecutorOutputFormats []string                     `json:"executor_output_formats,omitempty"`
	ManagementAPI         bool                         `json:"management_api"`
	UsagePlugin           bool                         `json:"usage_plugin"`
	QuotaProvider         bool                         `json:"quota_provider"`
}

func buildRegistration(cfg *PluginConfig) registration {
	return registration{
		SchemaVersion: pluginabi.SchemaVersion,
		Metadata: pluginapi.Metadata{
			Name:             pluginName,
			Version:          pluginVersion,
			Author:           pluginAuthor,
			GitHubRepository: pluginRepo,
			ConfigFields: []pluginapi.ConfigField{
				{Name: "plan", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{"coding-plan", "start-plan"}, Description: "Upstream plane: coding-plan uses api.z.ai/open.bigmodel.cn; start-plan uses the zcode.z.ai gateway with claimed trial plans."},
				{Name: "app_version", Type: pluginapi.ConfigFieldTypeString, Description: "ZCode desktop client version to impersonate (default 3.18.2)."},
				{Name: "device_mid", Type: pluginapi.ConfigFieldTypeString, Description: "Stable UUIDv4 X-Device-Mid; auto-persisted when empty."},
				{Name: "client_signing", Type: pluginapi.ConfigFieldTypeBoolean, Description: "Toggle Client Request Signing V4 on the coding-plan plane (default true)."},
				{Name: "claim", Type: pluginapi.ConfigFieldTypeObject, Description: "Auto-claim settings: enabled, origin, poll_interval_minutes, cooldown_minutes, plan_id, language."},
			},
		},
		Capabilities: registrationCapability{
			ModelRegistrar:        true,
			ModelProvider:         true,
			AuthProvider:          true,
			Executor:              true,
			ExecutorModelScope:    pluginapi.ExecutorModelScopeOAuth,
			ExecutorInputFormats:  []string{"anthropic"},
			ExecutorOutputFormats: []string{"anthropic"},
			ManagementAPI:         true,
			UsagePlugin:           true,
			QuotaProvider:         true,
		},
	}
}

// loginEntries describes every OAuth login entry the plugin can expose.
var loginEntries = []struct {
	ID   string
	Name string
}{
	{identifierZai, "Z.AI (GLM Coding Plan)"},
	{identifierZaiCn, "Z.AI China / BigModel (GLM Coding Plan)"},
}

// configuredLoginEntries resolves login_providers (default: both entries).
func configuredLoginEntries() []struct {
	ID   string
	Name string
} {
	cfg := rt.config()
	if len(cfg.LoginProviders) == 0 {
		return loginEntries
	}
	want := map[string]struct{}{}
	for _, raw := range cfg.LoginProviders {
		if id := normalizeProviderID(raw); id == identifierZai || id == identifierZaiCn {
			want[id] = struct{}{}
		}
	}
	out := make([]struct {
		ID   string
		Name string
	}, 0, len(want))
	for _, e := range loginEntries {
		if _, ok := want[e.ID]; ok {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return loginEntries // nothing valid configured — fall back to both
	}
	return out
}

func authIdentifierResponse() map[string]any {
	// The host aggregates [AuthProvider.Identifier()] + Identifiers() + entries
	// into the management-panel login list (callAuthProviderMetadata), deduping
	// by identifier. The primary identifier therefore points at the FIRST
	// OAuth entry so the plugin itself does not surface an extra unusable
	// "zcode" login card. The executor keeps its separate "zcode" provider key
	// via executor.identifier. login_providers config filters the entries.
	entries := configuredLoginEntries()
	ids := make([]string, 0, len(entries))
	cards := make([]map[string]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.ID)
		cards = append(cards, map[string]string{
			"Identifier": e.ID,
			"Name":       e.Name,
			"Logo":       "https://zcode.z.ai/favicon.ico",
		})
	}
	return map[string]any{
		"identifier":           ids[0],
		"identifiers":          ids,
		"entries":              cards,
		"credential_providers": ids,
	}
}
