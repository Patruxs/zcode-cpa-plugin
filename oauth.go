package main

// Server-mediated CLI login ("same oauth login process like zcode did"):
//
//	POST https://zcode.z.ai/api/v1/oauth/cli/init      → flow_id + authorize_url
//	GET  https://zcode.z.ai/app/oauth/login interstitial (browser bounces to
//	     zcode://oauth/callback after recording the authorization server-side)
//	GET  https://zcode.z.ai/api/v1/oauth/cli/poll/{id}  → pending | ready | failed
//
// No PKCE, no client_id, no local redirect server — mirrors zcode-api
// src/auth/oauth.ts byte-for-byte.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	zcodeAPIBaseOrigin = "https://zcode.z.ai"
	zcodeAPIBase       = "https://zcode.z.ai/api/v1"
	loginTimeout       = 5 * time.Minute
	pollHTTPTimeout    = 10 * time.Second
	appVersionPin      = "4.0.0"
)

type zcodeEnvelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// cliInitData mirrors oauth.ts CliInitData.
type cliInitData struct {
	FlowID          string `json:"flow_id"`
	PollToken       string `json:"poll_token"`
	AuthorizeURL    string `json:"authorize_url"`
	ExpiresAt       int64  `json:"expires_at"` // unix seconds
	PollIntervalSec int    `json:"poll_interval_sec"`
}

// cliPollData mirrors oauth.ts CliPollData. NOTE the family folding: BOTH zai
// and zai_cn surface their OAuth token under data.zai (the zai_cn flow's live
// ready poll carried no data.zai_cn key); bigmodel-type flows read
// data.bigmodel instead. zai-family payloads may additionally carry a linked
// BigModel credential in data.bigmodel.
type cliPollData struct {
	Status string `json:"status"`
	Token  string `json:"token"`
	User   struct {
		UserID json.RawMessage `json:"user_id"`
		Email  string          `json:"email"`
	} `json:"user"`
	Zai struct {
		AccessToken string `json:"access_token"`
	} `json:"zai"`
	Bigmodel struct {
		AccessToken string `json:"access_token"`
		CustomerID  string `json:"customer_id"`
	} `json:"bigmodel"`
}

// OAuthFlowTokens is what a ready poll yields.
type OAuthFlowTokens struct {
	AccessToken    string
	JWT            string
	UserID         string
	Email          string
	LinkedBigModel *struct {
		CustomerID  string
		AccessToken string
	}
}

// loginState is one pending poll-login session. The CPA management API
// caps the State string at 128 chars of [A-Za-z0-9-_.], so the State is a
// short random handle into this in-memory registry (a plugin restart mid-
// login simply requires the user to re-click the login URL).
type loginState struct {
	Provider  string
	PollToken string
	FlowID    string
	ExpiresAt time.Time
}

var loginSessions sync.Map // state string → *loginState

const loginStatePrefix = "zcodelogin-"

func registerLoginState(st *loginState) string {
	state := loginStatePrefix + randomHex(12)
	loginSessions.Store(state, st)
	// opportunistic GC of expired sessions
	now := time.Now()
	loginSessions.Range(func(key, value any) bool {
		if s, ok := value.(*loginState); ok && now.After(s.ExpiresAt) {
			loginSessions.Delete(key)
		}
		return true
	})
	return state
}

func lookupLoginState(state string) (*loginState, error) {
	v, ok := loginSessions.Load(strings.TrimSpace(state))
	if !ok {
		return nil, fmt.Errorf("login session not found — restart the login")
	}
	return v.(*loginState), nil
}

// buildDesktopOAuthRedirectParam mirrors oauth.ts buildDesktopOAuthRedirectParam.
func buildDesktopOAuthRedirectParam(appVersion string) string {
	u, _ := url.Parse(zcodeAPIBaseOrigin + "/app/oauth/login")
	q := u.Query()
	q.Set("redirect", "zcode://oauth/callback")
	q.Set("app_version", appVersion)
	u.RawQuery = q.Encode()
	return u.String()
}

// applyInterstitial appends the desktop interstitial as the redirect_uri
// (zai family incl. zai_cn) or redirect (bigmodel) query param.
func applyInterstitial(authorizeURL, provider, appVersion string) string {
	u, err := url.Parse(authorizeURL)
	if err != nil {
		return authorizeURL
	}
	interstitial := buildDesktopOAuthRedirectParam(appVersion)
	if provider == identifierZaiCn {
		sep := "?"
		if u.RawQuery != "" {
			sep = "&"
		}
		interstitial += sep + "provider=zai_cn"
	}
	param := "redirect_uri"
	if provider == "bigmodel" {
		param = "redirect"
	}
	q := u.Query()
	q.Set(param, interstitial)
	u.RawQuery = q.Encode()
	return u.String()
}

// startPollLogin performs the cli/init handshake and returns the login URL
// plus opaque state. Uses direct HTTP (management login plane, no request
// logging requirement).
func startPollLogin(provider, appVersion string) (string, string, time.Time, error) {
	pollToken := randomHex(32)
	// The zcode.z.ai server keys the flow by its own provider enum ("zai" |
	// "zai_cn"); the CPA-facing identifier "zai-cn" folds onto "zai_cn".
	upstreamProvider := provider
	if provider == identifierZaiCn {
		upstreamProvider = "zai_cn"
	}
	body := mustJSON(map[string]string{"provider": upstreamProvider})
	req, err := http.NewRequest(http.MethodPost, zcodeAPIBase+"/oauth/cli/init", strings.NewReader(string(body)))
	if err != nil {
		return "", "", time.Time{}, err
	}
	req.Header.Set("Authorization", "Bearer "+pollToken)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: pollHTTPTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("oauth init request failed: %w", err)
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	if resp.StatusCode != http.StatusOK {
		return "", "", time.Time{}, fmt.Errorf("oauth init HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	var env zcodeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Code != 0 {
		return "", "", time.Time{}, fmt.Errorf("oauth init rejected (code=%v): %s", env.Code, truncate(string(raw), 200))
	}
	var init cliInitData
	if err := json.Unmarshal(env.Data, &init); err != nil || init.FlowID == "" || init.AuthorizeURL == "" {
		return "", "", time.Time{}, fmt.Errorf("oauth init returned invalid response data")
	}
	loginURL := applyInterstitial(init.AuthorizeURL, provider, appVersion)
	expires := time.Now().Add(loginTimeout)
	if init.ExpiresAt > 0 {
		expires = time.Unix(init.ExpiresAt, 0)
	}
	st := &loginState{Provider: provider, PollToken: pollToken, FlowID: init.FlowID, ExpiresAt: expires}
	return loginURL, registerLoginState(st), expires, nil
}

// pollLoginOnce performs one poll round. Returns (tokens, pending, err).
func pollLoginOnce(st *loginState) (*OAuthFlowTokens, bool, error) {
	if time.Now().After(st.ExpiresAt) {
		return nil, false, fmt.Errorf("authorization timed out. Please retry login")
	}
	req, err := http.NewRequest(http.MethodGet, zcodeAPIBase+"/oauth/cli/poll/"+url.PathEscape(st.FlowID), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+st.PollToken)
	client := &http.Client{Timeout: pollHTTPTimeout}
	resp, err := client.Do(req)
	if err != nil {
		// Network errors retry as pending (oauth.ts pollOnce semantics).
		return nil, true, nil
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	switch {
	case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, true, nil
	case resp.StatusCode >= 400:
		return nil, false, fmt.Errorf("authorization failed. Please retry login (HTTP %d)", resp.StatusCode)
	}
	var env zcodeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, true, nil // malformed 200 bodies retry as pending
	}
	if env.Code != 0 {
		if env.Code == 3004 {
			return nil, false, fmt.Errorf("authorization flow invalid (invalid_flow) — restart the login")
		}
		return nil, false, fmt.Errorf("authorization failed (code=%d): %s", env.Code, env.Msg)
	}
	var data cliPollData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return nil, true, nil
	}
	switch data.Status {
	case "pending", "":
		return nil, true, nil
	case "failed":
		return nil, false, fmt.Errorf("authorization failed. Please retry login")
	case "ready":
	default:
		return nil, false, fmt.Errorf("authorization failed: unknown poll status %q", data.Status)
	}

	tokens := &OAuthFlowTokens{
		AccessToken: data.Zai.AccessToken,
		JWT:         data.Token,
		Email:       strings.TrimSpace(data.User.Email),
	}
	if data.User.UserID != nil {
		tokens.UserID = strings.TrimSpace(string(data.User.UserID))
		tokens.UserID = strings.Trim(tokens.UserID, `"`)
	}
	// Family-folded payload (oauth.ts): both zai AND zai-cn flows surface
	// their OAuth token under data.zai; only a "bigmodel"-typed flow would
	// read data.bigmodel, which this plugin never issues.
	_ = st.Provider
	if data.Bigmodel.AccessToken != "" || data.Bigmodel.CustomerID != "" {
		tokens.LinkedBigModel = &struct {
			CustomerID  string
			AccessToken string
		}{CustomerID: data.Bigmodel.CustomerID, AccessToken: data.Bigmodel.AccessToken}
	}
	if tokens.AccessToken == "" {
		return nil, false, fmt.Errorf("authorization ready but the poll payload carries no access token")
	}
	return tokens, false, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func readAllLimited(r interface{ Read([]byte) (int, error) }, limit int64) []byte {
	buf := make([]byte, 0, 4096)
	chunk := make([]byte, 4096)
	var total int64
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			total += int64(n)
			if total <= limit {
				buf = append(buf, chunk[:n]...)
			}
		}
		if err != nil {
			break
		}
		if total >= limit {
			break
		}
	}
	return buf
}
