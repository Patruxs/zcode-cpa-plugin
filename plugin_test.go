package main

// Unit tests for the pure-Go parts: signing primitives, body transforms,
// claim client/scheduler (against httptest), SSE framing, identity headers.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// ---------------------------------------------------------------------------
// HKDF — RFC 5869 Test Case 1 (SHA-256).
// ---------------------------------------------------------------------------

func TestHKDFRFC5869(t *testing.T) {
	ikm := make([]byte, 22)
	for i := range ikm {
		ikm[i] = 0x0b
	}
	salt := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	info := []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9}
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	got := hkdfSHA256(ikm, salt, info, 42)
	if fmt.Sprintf("%x", got) != want {
		t.Fatalf("HKDF mismatch: got %x", got)
	}
}

// ---------------------------------------------------------------------------
// parseSigningCredentialForm.
// ---------------------------------------------------------------------------

func TestParseSigningCredentialForm(t *testing.T) {
	p := parseSigningCredentialForm("keyid123.someSecret")
	if p == nil || p.APIKeyID != "keyid123" || p.Secret != "someSecret" || p.HandshakeField != "apiKey" {
		t.Fatalf("apiKey form parse failed: %+v", p)
	}
	if parseSigningCredentialForm("nodot") != nil {
		t.Fatal("bare key must not parse")
	}
	// project_access JWT form
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","sign_type":"SIGN"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"token_use":"project_access","api_key":"proj-key"}`))
	jwt := header + "." + payload + ".sig"
	p2 := parseSigningCredentialForm(jwt)
	if p2 == nil || p2.HandshakeField != "accessToken" || p2.APIKeyID != "proj-key" || p2.Secret != jwt {
		t.Fatalf("JWT form parse failed: %+v", p2)
	}
	// wrong token_use
	payload2 := base64.RawURLEncoding.EncodeToString([]byte(`{"token_use":"other","api_key":"proj-key"}`))
	if parseSigningCredentialForm(header+"."+payload2+".sig") != nil {
		t.Fatal("non-project_access JWT must not parse")
	}
}

// ---------------------------------------------------------------------------
// PoW — candidate must satisfy 8 leading zero bits.
// ---------------------------------------------------------------------------

func TestProofOfWork(t *testing.T) {
	start := time.Now()
	candidate := createProofOfWork("test-key", "session-1", "1700000000000")
	if candidate == "" {
		t.Fatal("pow returned empty")
	}
	if len(candidate) != powNonceBytes*2+8 {
		t.Fatalf("candidate length wrong: %s", candidate)
	}
	seedDigest := sha256Sum([]byte("test-key\n" + signingAppID + "\nsession-1\n1700000000000"))
	seed := hexLower(seedDigest)[:32]
	digest := sha256Sum([]byte(seed + "\n" + candidate))
	if !hasLeadingZeroBits(digest[:], powBits) {
		t.Fatal("candidate does not satisfy pow")
	}
	t.Logf("pow solved in %v: %s", time.Since(start), candidate)
}

// ---------------------------------------------------------------------------
// Body transforms.
// ---------------------------------------------------------------------------

func TestAnthropicCacheControl(t *testing.T) {
	body := map[string]any{
		"messages": []any{
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": "a", "cache_control": map[string]any{"type": "ephemeral"}},
				map[string]any{"type": "text", "text": "b"},
			}},
			map[string]any{"role": "assistant", "content": "final"},
		},
	}
	modified := applyAnthropicCacheControl(body)
	if !modified {
		t.Fatal("expected modification")
	}
	msgs := body["messages"].([]any)
	first := msgs[0].(map[string]any)["content"].([]any)
	if _, has := first[0].(map[string]any)["cache_control"]; has {
		t.Fatal("stale marker not cleared")
	}
	last := msgs[1].(map[string]any)["content"].([]any)
	block := last[0].(map[string]any)
	if block["cache_control"] == nil || block["type"] != "text" {
		t.Fatalf("last string-content message not converted+marked: %+v", block)
	}
}

func TestAnthropicUserId(t *testing.T) {
	body := map[string]any{}
	applyAnthropicUserId(body, `{"device_id":"mid","account_uuid":"","session_id":"s1"}`)
	meta := body["metadata"].(map[string]any)
	if !strings.Contains(meta["user_id"].(string), "device_id") {
		t.Fatalf("user_id not injected: %v", meta)
	}
	// preserve other metadata keys
	body2 := map[string]any{"metadata": map[string]any{"foo": "bar"}}
	applyAnthropicUserId(body2, "u1")
	meta2 := body2["metadata"].(map[string]any)
	if meta2["foo"] != "bar" || meta2["user_id"] != "u1" {
		t.Fatalf("metadata merge broken: %v", meta2)
	}
}

func TestStartPlanSystem(t *testing.T) {
	body := map[string]any{
		"system": "custom client system",
		"messages": []any{
			map[string]any{"role": "user", "content": "hello"},
		},
	}
	applyStartPlanSystem(body)
	system := body["system"].([]map[string]any)
	if len(system) != 3 {
		t.Fatalf("expected 3 system blocks, got %d", len(system))
	}
	if system[0]["text"] != "You are ZCode, an interactive agent" {
		t.Fatalf("cli prefix wrong: %v", system[0]["text"])
	}
	if system[1]["cache_control"] == nil {
		t.Fatal("stable block must be ephemeral")
	}
	b3 := system[2]["text"].(string)
	if !strings.Contains(b3, "# Finishing work") ||
		!strings.Contains(b3, "# Client instructions\ncustom client system") {
		t.Fatalf("block 3 must include ZCode 4.0.0 dynamic text and client instructions: %q", b3)
	}
}

func TestTransformFullBody(t *testing.T) {
	payload := []byte(`{"model":"glm-5.3-flash","max_tokens":200000,"thinking":{"type":"adaptive"},"output_config":{"effort":"medium"},"system":"sys","messages":[{"role":"user","content":"hi"}]}`)
	userID := buildAnthropicMetadataUserId("d", "sess_abc")
	out := transformAnthropicBody(payload, "start-plan", userID)
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("output not JSON: %v", err)
	}
	if obj["model"] != "GLM-5.3-Flash" {
		t.Fatalf("expected canonical model GLM-5.3-Flash, got %v", obj["model"])
	}
	if obj["max_tokens"].(float64) != 131072 {
		t.Fatalf("max_tokens not capped: %v", obj["max_tokens"])
	}
	if obj["thinking"].(map[string]any)["type"] != "enabled" {
		t.Fatalf("thinking not remapped: %v", obj["thinking"])
	}
	if obj["output_config"].(map[string]any)["effort"] != "high" {
		t.Fatalf("effort not remapped: %v", obj["output_config"])
	}
	if _, ok := obj["system"].([]any); !ok {
		t.Fatal("system not replaced with blocks")
	}
	meta := obj["metadata"].(map[string]any)
	uid := meta["user_id"].(string)
	if strings.Contains(uid, "sess_") {
		t.Fatalf("session prefix not stripped: %s", uid)
	}
	if !strings.Contains(uid, `"session_id":"abc"`) {
		t.Fatalf("session id wrong: %s", uid)
	}
}

// ---------------------------------------------------------------------------
// SSE scanner framing.
// ---------------------------------------------------------------------------

func TestSSEScanner(t *testing.T) {
	s := &sseScanner{}
	frames := s.push([]byte("event: a\ndata: 1\n\nevent: b\ndata: 2\n\nevent: c\ndata: 3"))
	if len(frames) != 2 {
		t.Fatalf("expected 2 complete frames, got %d: %v", len(frames), frames)
	}
	frames = s.push([]byte("\n\ntail"))
	if len(frames) != 1 || string(frames[0]) != "event: c\ndata: 3" {
		t.Fatalf("flush frame wrong: %v", frames)
	}
	if string(s.buf) != "tail" {
		t.Fatalf("tail buffer wrong: %q", s.buf)
	}
}

// ---------------------------------------------------------------------------
// Claim: classify, pick, and a full scheduler tick against httptest.
// ---------------------------------------------------------------------------

func TestClassifyClaimCode(t *testing.T) {
	for code, want := range map[int]string{
		1003: "already_claimed", 1005: "quota_exhausted", 3007: "captcha", 401: "login_required",
	} {
		if got := classifyClaimCode(code); got != want {
			t.Fatalf("classify(%d) = %s, want %s", code, got, want)
		}
	}
}

func TestPickPlan(t *testing.T) {
	plans := []claimablePlan{
		{PlanID: "a", Priority: 1},
		{PlanID: "b", Priority: 9},
		{PlanID: "c", Priority: 5},
	}
	if pickPlan(plans, "").PlanID != "b" {
		t.Fatal("highest priority must win")
	}
	if pickPlan(plans, "c").PlanID != "c" {
		t.Fatal("configured plan_id must win")
	}
}

func TestClaimSchedulerTick(t *testing.T) {
	var mu sync.Mutex
	var claimBody string
	var claimHeaders http.Header
	var previewSeen, claimSeen bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/billing/preview"):
			mu.Lock()
			previewSeen = true
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"code":0,"data":{"plans":[{"plan_id":"wk-test","name":"Weekend","priority":10,"ends_at":%d}]}}`, time.Now().Add(48*time.Hour).Unix())
		case strings.Contains(r.URL.Path, "/billing/claim"):
			mu.Lock()
			claimSeen = true
			claimBody = string(readAllLimited(r.Body, 64<<10))
			claimHeaders = r.Header.Clone()
			mu.Unlock()
			fmt.Fprintf(w, `{"code":0,"data":{"plan":{"plan_id":"wk-test","starts_at":%d,"ends_at":%d}}}`, time.Now().Unix(), time.Now().Add(48*time.Hour).Unix())
		case strings.Contains(r.URL.Path, "/marketing/touch"):
			fmt.Fprint(w, `{"code":0,"data":{"deliveries":[]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	// Seed a credential with a JWT.
	cred := &Credential{Type: identifierZai, APIKey: "k1.s1", JWT: "test-jwt"}
	rt.upsertCredential(cred)
	cfg := testClaimCfg(server.URL)

	ctl := &claimController{holds: map[string]time.Time{}, lastResults: map[string]string{}}
	ctl.tick(cfg, 10*time.Minute)

	mu.Lock()
	defer mu.Unlock()
	if !previewSeen {
		t.Fatal("preview endpoint not called")
	}
	if !claimSeen {
		t.Fatal("claim endpoint not called")
	}
	if !strings.Contains(claimBody, `"plan_id":"wk-test"`) {
		t.Fatalf("claim body wrong: %s", claimBody)
	}
	if claimHeaders.Get("Authorization") != "Bearer test-jwt" {
		t.Fatalf("claim Authorization wrong: %s", claimHeaders.Get("Authorization"))
	}
	if claimHeaders.Get("X-ZCode-App-Version") == "" || claimHeaders.Get("X-Platform") == "" {
		t.Fatalf("claim identity headers missing: %v", claimHeaders)
	}
	// success → hold until plan ends
	key := credentialKey(cred)
	if until, ok := ctl.holds[key]; !ok || time.Until(until) < 24*time.Hour {
		t.Fatalf("success must hold until ends_at: %v (until=%v)", ctl.holds, until)
	}
}

func TestClaimAlreadyClaimedHoldsUntilEnds(t *testing.T) {
	ends := time.Now().Add(30 * time.Hour).Unix()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/billing/claim") {
			fmt.Fprintf(w, `{"code":1003,"msg":"already claimed","data":{"plan":{"plan_id":"wk","ends_at":%d}}}`, ends)
			return
		}
		fmt.Fprintf(w, `{"code":0,"data":{"plans":[{"plan_id":"wk","priority":3}]}}`)
	}))
	defer server.Close()
	cred := &Credential{Type: identifierZai, APIKey: "k2.s2", JWT: "jwt2"}
	rt.upsertCredential(cred)
	cfg := testClaimCfg(server.URL)
	ctl := &claimController{holds: map[string]time.Time{}, lastResults: map[string]string{}}
	ctl.tick(cfg, 10*time.Minute)
	if until := ctl.holds[credentialKey(cred)]; time.Until(until) < 24*time.Hour {
		t.Fatalf("already_claimed must hold until ends_at: %v", until)
	}
}

func TestClaimCaptchaCooldown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/billing/claim") {
			fmt.Fprint(w, `{"code":3007,"msg":"captcha required"}`)
			return
		}
		fmt.Fprintf(w, `{"code":0,"data":{"plans":[{"plan_id":"wk","priority":3}]}}`)
	}))
	defer server.Close()
	cred := &Credential{Type: identifierZai, APIKey: "k3.s3", JWT: "jwt3"}
	rt.upsertCredential(cred)
	cfg := testClaimCfg(server.URL)
	ctl := &claimController{holds: map[string]time.Time{}, lastResults: map[string]string{}}
	ctl.tick(cfg, 10*time.Minute)
	until := ctl.holds[credentialKey(cred)]
	if time.Until(until) > 11*time.Minute || time.Until(until) < 9*time.Minute {
		t.Fatalf("captcha must cooldown ~10min: %v", until)
	}
}

// ---------------------------------------------------------------------------
// Marketing banner parse (wk-1030 shape).
// ---------------------------------------------------------------------------

func TestMarketingDeliveries(t *testing.T) {
	client := &claimClient{origin: "http://unused", appVersion: "3.18.2", platform: "test", deviceMid: newUUID(), language: "zh-CN"}
	raw := `{"code":0,"data":{"deliveries":[{"campaign_id":"camp1","banner":{"buttons":[{"action":{"type":"claim_zcode_plan","args":{"plan_id":"wk-banner"}}}],"background":{"args":{"zcode_plan":{"plan_id":"wk-banner","name":"Banner Plan","priority":7}}}}}]}}`
	var env struct {
		Code int `json:"code"`
		Data struct {
			Deliveries []json.RawMessage `json:"deliveries"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatal(err)
	}
	_ = client
	plans := []claimablePlan{}
	for _, d := range env.Data.Deliveries {
		var delivery map[string]any
		if json.Unmarshal(d, &delivery) == nil {
			collectZcodePlans(delivery, &plans, 0)
		}
	}
	if len(plans) != 1 || plans[0].PlanID != "wk-banner" || plans[0].Priority != 7 {
		t.Fatalf("zcode_plan not collected: %+v", plans)
	}
}

// ---------------------------------------------------------------------------
// Identity headers shape.
// ---------------------------------------------------------------------------

func TestBuildLlmIdentityHeaders(t *testing.T) {
	pairs := buildLlmIdentityHeaders()
	joined := map[string]string{}
	for _, p := range pairs {
		joined[strings.ToLower(p[0])] = p[1]
	}
	if joined["user-agent"] != "ZCode/4.0.0" {
		t.Fatalf("UA wrong: %s", joined["user-agent"])
	}
	if joined["x-title"] != "Z Code@electron" {
		t.Fatalf("X-Title wrong: %s", joined["x-title"])
	}
	if joined["x-platform"] != "darwin-x64" || joined["x-os-category"] != "macos" || joined["x-os-version"] != "21.6.0" {
		t.Fatalf("OS fingerprint wrong: platform=%s cat=%s ver=%s", joined["x-platform"], joined["x-os-category"], joined["x-os-version"])
	}
	if joined["x-client-timezone"] != "Europe/Berlin" {
		t.Fatalf("timezone wrong: %s", joined["x-client-timezone"])
	}
	if _, ok := joined["x-device-mid"]; ok {
		t.Fatal("X-Device-Mid must never ride the LLM plane")
	}
	if joined["x-zcode-agent"] != "glm" {
		t.Fatal("X-ZCode-Agent must be glm")
	}

	// Verify start-plan base headers match ZCode 4.0.0 chatheaders.go
	cred := &Credential{Type: identifierZai, JWT: "jwt-tok"}
	chatPairs := buildBaseHeaderPairs(cred, "start-plan", "sess-1", nil)
	chat := map[string]string{}
	for _, p := range chatPairs {
		chat[strings.ToLower(p[0])] = p[1]
	}
	if chat["user-agent"] != "ZCode/4.0.0 ai-sdk/provider-utils/4.0.27 runtime/node.js/24" {
		t.Fatalf("chat UA wrong: %s", chat["user-agent"])
	}
	if chat["x-api-key"] != "jwt-tok" || chat["authorization"] != "Bearer jwt-tok" {
		t.Fatalf("start-plan auth headers wrong: %v", chat)
	}
	if chat["anthropic-beta"] != "mid-conversation-system-2026-04-07" {
		t.Fatalf("anthropic-beta wrong: %s", chat["anthropic-beta"])
	}
	if chat["x-zcode-query-source"] != "main_turn" {
		t.Fatalf("x-zcode-query-source missing: %v", chat)
	}
}

// helpers
func sha256Sum(b []byte) []byte {
	d := sha256.New()
	d.Write(b)
	return d.Sum(nil)
}

func hexLower(b []byte) string { return strings.ToLower(hex.EncodeToString(b)) }

func osWriteFile(path string, data []byte, perm os.FileMode) error {
	return os.WriteFile(path, data, perm)
}

// ---------------------------------------------------------------------------
// Captcha: pool TTL, challenge detection, gate semantics.
// ---------------------------------------------------------------------------

func TestCaptchaChallengeDetection(t *testing.T) {
	if isCaptchaChallenge(200, map[string][]string{"x-aliyun-captcha-verify-param": {"x"}}, nil) {
		t.Fatal("2xx must not be a challenge")
	}
	if !isCaptchaChallenge(403, map[string][]string{"X-Aliyun-Captcha-Verify-Param": {"abc"}}, nil) {
		t.Fatal("header challenge not detected")
	}
	if !isCaptchaChallenge(403, nil, []byte(`{"code":3007,"msg":"captcha"}`)) {
		t.Fatal("3007 body challenge not detected")
	}
	if isCaptchaChallenge(403, nil, []byte(`{"code":1005}`)) {
		t.Fatal("other biz codes must not trip the detector")
	}
}

func TestCaptchaGateSemantics(t *testing.T) {
	m := &captchaManager{}
	// nil config + no last-good → required (fail-closed for start-plan).
	required, _ := m.GateRequired()
	if !required {
		t.Fatal("missing config must be treated as required")
	}
	// explicit disable.
	m.cfg = &captchaGateConfig{Enabled: false}
	m.cfgExpires = time.Now().Add(time.Hour)
	required, _ = m.GateRequired()
	if required {
		t.Fatal("enabled:false must disable the gate")
	}
	// active but partial fields → disabled (qV fail-open mirror).
	m.cfg = &captchaGateConfig{Enabled: true, Region: "sgp", Prefix: "", SceneID: ""}
	required, _ = m.GateRequired()
	if required {
		t.Fatal("partial captcha config must fail open")
	}
	// full config → required.
	m.cfg = &captchaGateConfig{Enabled: true, Region: "sgp", Prefix: "no8xfe", SceneID: "11xygtvd"}
	required, region := m.GateRequired()
	if !required || region != "sgp" {
		t.Fatalf("full config must require captcha (region=%s)", region)
	}
	// skip_model_request=true → claim still requires captcha, chat skips it.
	m.cfg = &captchaGateConfig{Enabled: true, Region: "sgp", Prefix: "no8xfe", SceneID: "11xygtvd", SkipModelRequest: true}
	if reqClaim, _ := m.GateRequired(); !reqClaim {
		t.Fatal("claim gate must stay required when skip_model_request=true")
	}
	if reqChat, _ := m.GateRequiredForChat(); reqChat {
		t.Fatal("chat gate must skip when skip_model_request=true")
	}
}

func TestCaptchaPoolTake(t *testing.T) {
	m := &captchaManager{poolSize: 2}
	m.tokens = []captchaToken{{Param: "fresh", Region: "sgp", Expires: time.Now().Add(time.Minute)}}
	tok, err := m.poolTake(context.Background())
	if err != nil || tok.Param != "fresh" {
		t.Fatalf("pool take failed: %v %v", tok, err)
	}
	if len(m.tokens) != 0 {
		t.Fatal("token not consumed")
	}
	// expired token → falls through to solve (solver missing → error).
	m.tokens = []captchaToken{{Param: "stale", Region: "sgp", Expires: time.Now().Add(-time.Minute)}}
	if _, err := m.poolTake(context.Background()); err == nil {
		t.Fatal("expired token with no solver must error, not hand out stale token")
	}
}

// testClaimCfg builds a claim test config with the captcha gate off (the
// fail-closed default mirrors the upstream behavior when no solver exists).
func testClaimCfg(origin string) *PluginConfig {
	disabled := false
	cfg := (&PluginConfig{Claim: ClaimConfig{Origin: origin}}).normalized()
	cfg.Captcha.Enabled = &disabled
	return cfg
}

// ---------------------------------------------------------------------------
// Captcha: sidecar spawn + pool + header attach, with a fake solver script.
// ---------------------------------------------------------------------------

func TestCaptchaSolverSpawnAndHeaders(t *testing.T) {
	dir := t.TempDir()
	solver := dir + "/fake-solver.sh"
	script := "#!/bin/sh\nprintf '%s' '{\"ok\":true,\"verify_param\":\"PARAM-1\",\"region\":\"sgp\"}'\n"
	if err := osWriteFile(solver, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &captchaManager{solverPath: solver, appVersion: "3.18.2", timeoutMs: 20000, poolSize: 2, deviceMid: "d1"}

	// 1. direct solve.
	tok, err := m.solveCaptcha(context.Background())
	if err != nil || tok.Param != "PARAM-1" || tok.Region != "sgp" {
		t.Fatalf("solve failed: %v %+v", err, tok)
	}

	// 2. headers with gate active.
	m.cfg = &captchaGateConfig{Enabled: true, Region: "sgp", Prefix: "no8xfe", SceneID: "11xygtvd"}
	m.cfgExpires = time.Now().Add(time.Hour)
	pairs, err := m.captchaHeaderPairs(context.Background(), 20*time.Second)
	if err != nil {
		t.Fatalf("header acquisition failed: %v", err)
	}
	if len(pairs) != 2 || pairs[0][0] != "X-Aliyun-Captcha-Verify-Param" || pairs[1][0] != "X-Aliyun-Captcha-Verify-Region" {
		t.Fatalf("captcha header pairs wrong: %v", pairs)
	}

	// 3. broken solver → clear error, no headers.
	broken := dir + "/broken-solver.sh"
	osWriteFile(broken, []byte("#!/bin/sh\necho '{\"ok\":false,\"error\":\"boom\"}'\n"), 0o755)
	m.mu.Lock()
	m.solverPath = broken
	m.tokens = nil
	m.mu.Unlock()
	if _, _, err := m.Acquire(context.Background(), 20*time.Second); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("solver error not surfaced: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Usage aggregation.
// ---------------------------------------------------------------------------

func TestUsageAggregation(t *testing.T) {
	now := time.Now()
	rec1 := &pluginapi.UsageRecord{
		RequestID:   "r1",
		Provider:    "zai",
		Model:       "glm-5.3",
		AuthID:      "zai/k1.s1",
		Stream:      true,
		RequestedAt: now,
		Latency:     2 * time.Second,
		TTFT:        300 * time.Millisecond,
		Detail: pluginapi.UsageDetail{
			InputTokens:  100,
			OutputTokens: 50,
			TotalTokens:  150,
			CachedTokens: 10,
		},
	}
	recordUsage(rec1)
	recordUsage(rec1)
	failed := &pluginapi.UsageRecord{
		Provider:    "zai",
		Model:       "glm-5.3",
		AuthID:      "zai/k1.s1",
		RequestedAt: now,
		Failed:      true,
		Failure:     pluginapi.UsageFailure{StatusCode: 401},
	}
	recordUsage(failed)

	day := usageDay(now)
	usageStats.mu.Lock()
	b := usageStats.entries["zai/k1.s1"]["glm-5.3"][day]
	usageStats.mu.Unlock()
	if b == nil {
		t.Fatal("bucket missing")
	}
	if b.Requests != 3 || b.Failed != 1 || b.InputTokens != 200 || b.TotalTokens != 300 || b.Streams != 2 {
		t.Fatalf("aggregate wrong: %+v", b)
	}
	if !strings.Contains(string(usageSummaryJSON()), `"credential": "zai/k1.s1"`) {
		t.Fatal("summary missing credential")
	}
	// day trim: 20 distinct days → only the last usageDaysLookback survive
	for i := 1; i <= 20; i++ {
		recOld := *rec1
		recOld.AuthID = "zai/trim-test"
		recOld.RequestedAt = now.AddDate(0, 0, -i)
		recordUsage(&recOld)
	}
	usageStats.mu.Lock()
	dayList := usageStats.days["zai/trim-test"]["glm-5.3"]
	dayCount := len(dayList)
	dropped := usageDay(now.AddDate(0, 0, -20)) // beyond the 14-day window
	_, existsDropped := usageStats.entries["zai/trim-test"]["glm-5.3"][dropped]
	usageStats.mu.Unlock()
	if dayCount != usageDaysLookback {
		t.Fatalf("day list should equal lookback, got %d", dayCount)
	}
	if existsDropped {
		t.Fatal("day beyond the lookback window should have been dropped")
	}
}

// ---------------------------------------------------------------------------
// Quota mapping.
// ---------------------------------------------------------------------------

func TestQuotaBucketFromLimit(t *testing.T) {
	total, remaining, used, reset := 1000.0, 250.0, 750.0, 1.7e12
	b := bucketFromLimit(monitorLimit{Type: "TOKENS_LIMIT", Unit: "5h", Total: &total, Remaining: &remaining, Used: &used, NextResetTime: &reset}, 0)
	if b.Window != "5h" {
		t.Fatalf("window label wrong: %q", b.Window)
	}
	if b.RemainingFraction != 0.25 {
		t.Fatalf("remaining fraction wrong: %v", b.RemainingFraction)
	}
	if !strings.Contains(b.Description, "750 / 1000") {
		t.Fatalf("description wrong: %q", b.Description)
	}
	if b.ResetTime == "" {
		t.Fatal("reset time missing (ms epoch not normalized)")
	}
	// percentage fallback
	pct := 80.0
	b2 := bucketFromLimit(monitorLimit{Type: "TIME_LIMIT", Percentage: &pct}, 1)
	if math.Abs(b2.RemainingFraction-0.2) > 1e-9 {
		t.Fatalf("percentage fallback wrong: %v", b2.RemainingFraction)
	}
	// unlimited
	b3 := bucketFromLimit(monitorLimit{Type: "TOKENS_LIMIT"}, 2)
	if b3.RemainingFraction != 1 {
		t.Fatal("unlimited must be full remaining")
	}
}

func TestQuotaBucketFromBalance(t *testing.T) {
	rem, tot, exp := 30.0, 100.0, 1.8e12
	b := bucketFromBalance(balanceEntry{ShowName: "Weekend Pack", RemainingUnits: &rem, TotalUnits: &tot, UnitType: "token", ExpiresAt: &exp})
	if b.RemainingFraction != 0.3 {
		t.Fatalf("balance fraction wrong: %v", b.RemainingFraction)
	}
	if b.Window != "token" || b.ResetTime != "" || b.Description != "Weekend Pack 30/100" {
		t.Fatalf("balance bucket wrong: %+v", b)
	}
	big, bigTotal := 2.5e6, 3e6
	if d := bucketFromBalance(balanceEntry{ShowName: "GLM-5.4", RemainingUnits: &big, TotalUnits: &bigTotal}).Description; d != "GLM-5.4 2.5M/3M" {
		t.Fatalf("balance label wrong: %q", d)
	}
	if title := startPlanTitle([]balanceEntry{{ExpiresAt: &exp}}); title != "Start Plan · ends 2027-01-15 08:00 UTC" {
		t.Fatalf("plan title wrong: %q", title)
	}
	if title := startPlanTitle(nil); title != "Start Plan" {
		t.Fatalf("plan title wrong: %q", title)
	}
	// Mixed units: 1.8e12 ms (2027-01-15) is earlier than 1.9e9 s (2030-03-17).
	earlierMs, laterSec := 1.8e12, 1.9e9
	if title := startPlanTitle([]balanceEntry{{ExpiresAt: &earlierMs}, {ExpiresAt: &laterSec}}); title != "Start Plan · ends 2030-03-17 17:46 UTC" {
		t.Fatalf("mixed-unit plan title wrong: %q", title)
	}
}

func TestCredentialFileName(t *testing.T) {
	withEmail := credentialFileName(identifierZai, &Credential{Email: "ab****yz@example.com", UserID: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", APIKey: "k1"})
	if withEmail != "zcode-zai-ab____yz@example.com-0a1b2c3d-4e5.json" {
		t.Fatalf("file name wrong: %q", withEmail)
	}
	withoutEmail := credentialFileName(identifierZai, &Credential{Email: "u1", UserID: "u1", APIKey: "k1"})
	if withoutEmail != "zcode-zai-u1.json" {
		t.Fatalf("file name wrong: %q", withoutEmail)
	}
	longEmail := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 185) + ".com"
	long := credentialFileName(identifierZaiCn, &Credential{Email: longEmail, UserID: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", APIKey: "k1"})
	if len(long) > 255 || !strings.HasSuffix(long, "-0a1b2c3d-4e5.json") {
		t.Fatalf("long file name not bounded (%d bytes): %q", len(long), long)
	}
}

func TestPickAccountEmail(t *testing.T) {
	cases := []struct{ current, userID, full, poll, want string }{
		{"ab****yz@example.com", "u1", "someone@example.com", "", "someone@example.com"},
		{"ab****yz@example.com", "u1", "", "cd****wx@example.com", "ab****yz@example.com"},
		{"u1", "u1", "", "ab****yz@example.com", "ab****yz@example.com"},
		{"u1", "u1", "", "guest-1@guest.com", "u1"},
		{"u1", "u1", "", "", "u1"},
		{"", "", "", "ab****yz@example.com", "ab****yz@example.com"},
	}
	for _, c := range cases {
		if got := pickAccountEmail(c.current, c.userID, c.full, c.poll); got != c.want {
			t.Fatalf("pickAccountEmail(%q, %q, %q, %q) = %q, want %q", c.current, c.userID, c.full, c.poll, got, c.want)
		}
	}
}

func TestQuotaFetchParseMonitor(t *testing.T) {
	cred := &Credential{Type: identifierZai, APIKey: "k1.s1"}
	req := pluginapi.QuotaFetchRequest{AuthID: "zai/k1.s1", Provider: identifierZai, StorageJSON: cred.storageJSON()}
	// fetchMonitorQuota against a live reject is network-dependent — test the
	// envelope parse path via httptest instead.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, quotaMonitorPath) {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "k1.s1" {
			t.Errorf("monitor Authorization must be the raw credential string, got %q", r.Header.Get("Authorization"))
		}
		fmt.Fprintf(w, `{"code":200,"data":{"level":"max","server_time":1700000000,"limits":[{"type":"TOKENS_LIMIT","unit":"5h","number":1000,"usage":300,"remaining":700,"percentage":30,"next_reset_time":1799999999}]}}`)
	}))
	defer srv.Close()
	// fetchMonitorQuota uses a fixed host — exercise through quotaFetch? It
	// builds monitorHost from the credential family, so swap via the module
	// variable is not available; call the parser pieces directly.
	data, err := fetchMonitorQuota(srv.URL, "k1.s1")
	if err != nil {
		t.Fatalf("monitor fetch failed: %v", err)
	}
	if data.Level != "max" || len(data.Limits) != 1 {
		t.Fatalf("monitor parse wrong: %+v", data)
	}
	b := bucketFromLimit(data.Limits[0], 0)
	if b.Window != "5h" || b.RemainingFraction != 0.7 {
		t.Fatalf("mapping wrong: %+v", b)
	}
	_ = cred
	_ = req
}

// TestCaptchaManagerStopHaltsRefillLoop guards the hot-reload path: the host
// never unmaps a c-shared plugin, so stop() must end the refill loop, and a
// later start() must be able to run it again.
func TestCaptchaManagerStopHaltsRefillLoop(t *testing.T) {
	m := &captchaManager{}
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancel = cancel
	m.tokens = []captchaToken{{Param: "p", Expires: time.Now().Add(time.Minute)}}
	m.mu.Unlock()

	done := make(chan struct{})
	go func() { m.refillLoop(ctx); close(done) }()

	m.stop()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("refillLoop did not exit after stop()")
	}
	if m.isRunning() || len(m.tokens) != 0 {
		t.Fatalf("stop() must clear running state and pool, got running=%v tokens=%d", m.isRunning(), len(m.tokens))
	}
	m.stop() // idempotent
}

// writeSlowSolver writes a fake solver that ignores its input and sleeps, so
// only cancellation can end it early.
func writeSlowSolver(t *testing.T) string {
	t.Helper()
	solver := t.TempDir() + "/slow-solver.sh"
	script := "#!/bin/sh\nexec sleep 30\n"
	if err := osWriteFile(solver, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return solver
}

// TestSolveCaptchaKilledOnCancel: no solver process may outlive its caller.
func TestSolveCaptchaKilledOnCancel(t *testing.T) {
	m := &captchaManager{solverPath: writeSlowSolver(t), timeoutMs: 45000}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := m.solveCaptcha(ctx)
	if err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("expected a cancellation error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("solver not killed promptly on cancel: %v", elapsed)
	}
}

// TestAcquireBudgetKillsSolver: an exhausted budget must kill the solver
// instead of leaving it running detached.
func TestAcquireBudgetKillsSolver(t *testing.T) {
	m := &captchaManager{solverPath: writeSlowSolver(t), timeoutMs: 45000}
	start := time.Now()
	_, _, err := m.Acquire(context.Background(), 300*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("expected a budget error, got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	m.mu.Lock()
	solving := m.solving
	m.mu.Unlock()
	if solving != 0 {
		t.Fatalf("solver still running after budget expired (solving=%d, %v elapsed)", solving, time.Since(start))
	}
}

// TestClaimStopAbortsInflightRequest: quiesce/shutdown must not wait out a
// slow upstream — the in-flight claim request is canceled and stop returns.
func TestClaimStopAbortsInflightRequest(t *testing.T) {
	entered := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Second):
		}
	}))
	defer server.Close()

	rt.upsertCredential(&Credential{Type: identifierZai, APIKey: "stop.test", JWT: "test-jwt"})
	ctx, cancel := context.WithCancel(context.Background())
	ctl := &claimController{ctx: ctx, cancel: cancel, done: make(chan struct{}),
		holds: map[string]time.Time{}, lastResults: map[string]string{}, warmedDay: map[string]string{}}
	go func() { defer close(ctl.done); ctl.tick(testClaimCfg(server.URL), time.Minute) }()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("claim tick never reached the upstream")
	}
	start := time.Now()
	ctl.stop()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stop() waited on the in-flight request: %v", elapsed)
	}
	select {
	case <-ctl.done:
	default:
		t.Fatal("tick still running after stop() returned")
	}
}

// TestQuiesceStopsBackgroundAndRegisterRestarts drives the RPC methods the
// host uses on hot replacement: quiesce must stop the background loops, and
// a following register (host rollback) must start them again.
func TestQuiesceStopsBackgroundAndRegisterRestarts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	yaml := []byte("plan: start-plan\nclaim:\n  enabled: true\n  origin: http://127.0.0.1:9\ncaptcha:\n  enabled: false\n")
	req, _ := json.Marshal(rpcLifecycleEnvelope{ConfigYAML: yaml})
	defer shutdownRuntime()

	if _, err := handleMethod(pluginabi.MethodPluginRegister, req); err != nil {
		t.Fatalf("register: %v", err)
	}
	assertRunning := func(stage string, want bool) {
		t.Helper()
		rt.mu.Lock()
		started, ctl := rt.started, rt.claimCtl
		rt.mu.Unlock()
		if started != want || (ctl != nil) != want || captchaMgr.isRunning() != want {
			t.Fatalf("%s: started=%v claimCtl=%v captcha=%v, want all %v", stage, started, ctl != nil, captchaMgr.isRunning(), want)
		}
	}
	assertRunning("after register", true)

	rt.mu.Lock()
	oldCtl := rt.claimCtl
	rt.mu.Unlock()
	if _, err := handleMethod(pluginabi.MethodPluginQuiesce, nil); err != nil {
		t.Fatalf("quiesce: %v", err)
	}
	assertRunning("after quiesce", false)
	select {
	case <-oldCtl.done:
	default:
		t.Fatal("claim loop goroutine still alive after quiesce")
	}

	if _, err := handleMethod(pluginabi.MethodPluginRegister, req); err != nil {
		t.Fatalf("re-register: %v", err)
	}
	assertRunning("after rollback register", true)

	if _, err := handleMethod(pluginabi.MethodPluginShutdown, nil); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	assertRunning("after shutdown", false)
}

// TestGatewayEnvelopeErrorOn2xx covers the start-plan gateway answering HTTP 200 with
// its business envelope instead of an Anthropic message (observed live:
// {"code":1005,"msg":"exceed quota limit","logid":"..."}).
func TestGatewayEnvelopeErrorOn2xx(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		biz    int
		status int
		code   string
	}{
		{"quota", `{"code":1005,"msg":"exceed quota limit","logid":"abc"}`, 1005, http.StatusTooManyRequests, "credential_quota"},
		{"captcha", `{"code":3007,"msg":"captcha required","logid":"abc"}`, 3007, http.StatusForbidden, "request_scoped"},
		{"empty reply", `{"code":0,"msg":"","logid":"abc"}`, 0, http.StatusBadGateway, "upstream_error"},
		{"empty body", ``, 0, http.StatusBadGateway, "upstream_error"},
	}
	for _, tc := range cases {
		biz, err := gatewayEnvelopeError([]byte(tc.body))
		if err == nil {
			t.Fatalf("%s: expected an error", tc.name)
		}
		if biz != tc.biz || err.HTTPStatus != tc.status || err.Code != tc.code {
			t.Fatalf("%s: got biz=%d status=%d code=%s", tc.name, biz, err.HTTPStatus, err.Code)
		}
	}
	for _, ok := range []string{
		`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"pong"}]}`,
		`{"type":"error","error":{"type":"overloaded_error","message":"x"}}`,
		`{"code":1005}`, // no msg/logid → not the gateway envelope shape
		`[1,2]`,
	} {
		if biz, err := gatewayEnvelopeError([]byte(ok)); err != nil || biz != 0 {
			t.Fatalf("normal payload misclassified: %s → biz=%d err=%v", ok, biz, err)
		}
	}
}

func TestResolveFullAccountEmail(t *testing.T) {
	for value, want := range map[string]bool{
		"someone@example.com":   true,
		"so****ne@example.com":  false,
		"guest-123@guest.com":   false,
		"0a1b2c3d-4e5f":         false,
		"":                      false,
		"trailing@":             false,
		"with space@example.io": false,
	} {
		if got := isFullEmail(value); got != want {
			t.Fatalf("isFullEmail(%q) = %v, want %v", value, got, want)
		}
	}

	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"id":"u1","email":"claim@example.com"}`))
	token := "eyJhbGciOiJIUzI1NiJ9." + claims + ".sig"
	if got := emailFromJWT(token); got != "claim@example.com" {
		t.Fatalf("emailFromJWT = %q", got)
	}
	if got := emailFromJWT("opaque-token"); got != "" {
		t.Fatalf("emailFromJWT on opaque token = %q", got)
	}
	if got := resolveFullAccountEmail(identifierZai, &OAuthFlowTokens{AccessToken: token}); got != "claim@example.com" {
		t.Fatalf("claim email not used: %q", got)
	}
	if got := resolveFullAccountEmail(identifierZai, &OAuthFlowTokens{Email: "poll@example.com", AccessToken: token}); got != "poll@example.com" {
		t.Fatalf("poll email not preferred: %q", got)
	}

	reply := `{"id":"u1","email":"remote@example.com"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auths/" || r.Header.Get("Authorization") != "Bearer opaque-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(reply))
	}))
	defer server.Close()
	previous := chatAccountHosts[identifierZai]
	chatAccountHosts[identifierZai] = server.URL
	defer func() { chatAccountHosts[identifierZai] = previous }()

	if got := resolveFullAccountEmail(identifierZai, &OAuthFlowTokens{AccessToken: "opaque-token"}); got != "remote@example.com" {
		t.Fatalf("chat email not resolved: %q", got)
	}
	if got := resolveFullAccountEmail(identifierZai, &OAuthFlowTokens{AccessToken: "rejected"}); got != "" {
		t.Fatalf("rejected token yielded %q", got)
	}
	reply = `{"id":"g1","email":"guest-1795846735373@guest.com"}`
	if got := resolveFullAccountEmail(identifierZai, &OAuthFlowTokens{AccessToken: "opaque-token"}); got != "" {
		t.Fatalf("guest identity accepted: %q", got)
	}

	full := credentialFileName(identifierZai, &Credential{Email: "remote@example.com", UserID: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", APIKey: "k1"})
	if full != "zcode-zai-remote@example.com-0a1b2c3d-4e5.json" {
		t.Fatalf("file name wrong: %q", full)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRefreshBackfillLabelNoDoubleSuffix: when login found no email
// (Email == UserID), the host stores the login label "<base> — <user id>".
// The refresh backfill must replace that suffix, not append a second one.
func TestRefreshBackfillLabelNoDoubleSuffix(t *testing.T) {
	previous := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if strings.HasSuffix(r.URL.Path, "/getCustomerInfo") {
			_, _ = rec.WriteString(`{"code":200,"data":{"email":"ab****yz@example.com"}}`)
		} else {
			_, _ = rec.WriteString(`{}`)
		}
		return rec.Result(), nil
	})
	defer func() { http.DefaultTransport = previous }()

	// What the host persists after login: StorageJSON overlaid with Metadata.
	persist := func(storage []byte, meta map[string]any) []byte {
		out := map[string]any{}
		if err := json.Unmarshal(storage, &out); err != nil {
			t.Fatalf("storage json: %v", err)
		}
		for k, v := range meta {
			out[k] = v
		}
		raw, _ := json.Marshal(out)
		return raw
	}
	cred := &Credential{Type: identifierZai, APIKey: "k1", Secret: "s1", UserID: "u1", Email: "u1", Label: "Z.AI Coding Plan"}
	loginLabel := labelWithAccount(cred, cred.Email)
	if loginLabel != "Z.AI Coding Plan — u1" {
		t.Fatalf("login label wrong: %q", loginLabel)
	}
	stored := persist(cred.storageJSON(), map[string]any{"type": identifierZai, "label": loginLabel, "email": cred.Email})

	for i := 0; i < 2; i++ {
		resp := handleAuthRefresh(pluginapi.AuthRefreshRequest{AuthID: "zai/k1", StorageJSON: stored})
		stored = persist(resp.Auth.StorageJSON, resp.Auth.Metadata)
		got, err := parseCredential(stored)
		if err != nil {
			t.Fatalf("refresh %d: %v", i+1, err)
		}
		if got.Label != "Z.AI Coding Plan — ab****yz@example.com" || got.Email != "ab****yz@example.com" {
			t.Fatalf("refresh %d: label=%q email=%q", i+1, got.Label, got.Email)
		}
	}
}

func TestResolveZaiCredentialAllowsCopy403(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/z/login":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"access_token":"biz-tok-123"}}`))
		case "/api/biz/customer/getCustomerInfo":
			if r.Header.Get("Authorization") != "Bearer biz-tok-123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":200,"data":{"email":"du****ng@gmail.com","organizations":[{"organizationId":"org-1","organizationName":"默认机构","projects":[{"projectId":"proj-1","projectName":"默认项目","projectType":1}]}]}}`))
		case "/api/biz/v1/organization/org-1/projects/proj-1/api_keys":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":200,"data":[{"name":"zcode-api-key","apiKey":"3fd588f19a8b4a7a9e98d1b6a808d326"}]}`))
		case "/api/biz/v1/organization/org-1/projects/proj-1/api_keys/copy/3fd588f19a8b4a7a9e98d1b6a808d326":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":403,"msg":"copy secret disabled"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prev := zaiBizHost
	zaiBizHost = srv.URL
	defer func() { zaiBizHost = prev }()

	cred, err := resolveCodingPlanCredential("oauth-tok", identifierZai, "uid-1", nil)
	if err != nil {
		t.Fatalf("expected resolveCodingPlanCredential to tolerate api_keys/copy 403, got err: %v", err)
	}
	if cred.APIKey != "3fd588f19a8b4a7a9e98d1b6a808d326" {
		t.Fatalf("unexpected api key: %q", cred.APIKey)
	}
	if cred.Secret != "" {
		t.Fatalf("expected empty secret on 403 copy, got %q", cred.Secret)
	}
	if cred.OAuthAccessToken != "biz-tok-123" {
		t.Fatalf("expected stored biz token, got %q", cred.OAuthAccessToken)
	}
	if cred.Email != "du****ng@gmail.com" {
		t.Fatalf("expected account email, got %q", cred.Email)
	}
}

func TestRequestBizApiIncludesBodyOn403(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":403,"msg":"forbidden_by_policy"}`))
	}))
	defer srv.Close()

	_, err := requestBizApi(srv.URL+"/test", "Bearer tok", http.MethodGet, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "forbidden_by_policy") {
		t.Fatalf("expected HTTP 403 and body snippet in error, got: %v", err)
	}
}

func TestZaiPATMintWhenSecretMissing(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","sign_type":"SIGN"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"token_use":"project_access","api_key":"key-123","exp":%d}`, time.Now().Add(time.Hour).Unix())))
	fakePAT := header + "." + payload + ".sig"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/biz/customer/getCustomerInfo":
			if r.Header.Get("Authorization") != "Bearer biz-tok-123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":200,"data":{"organizations":[{"organizationId":"org-1","organizationName":"默认机构","projects":[{"projectId":"proj-1","projectName":"默认项目","projectType":1}]}]}}`))
		case "/api/biz/v1/organization/org-1/projects/proj-1/api_keys/key-123/access_tokens":
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer biz-tok-123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":200,"data":{"accessToken":"` + fakePAT + `"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prev := zaiBizHost
	zaiBizHost = srv.URL
	defer func() { zaiBizHost = prev }()

	sm := newSigningManager(true, "4.0.0")
	cred := &Credential{
		Type:             identifierZai,
		APIKey:           "key-123",
		Secret:           "",
		OAuthAccessToken: "biz-tok-123",
	}
	got := sm.codingPlanAuthToken(cred)
	if got != fakePAT {
		t.Fatalf("expected minted PAT %q, got %q", fakePAT, got)
	}
}
