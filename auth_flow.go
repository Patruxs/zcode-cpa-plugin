package main

// auth.* RPC handlers: parse, login start/poll, refresh.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// handleAuthParse accepts any auth file whose "type" is zai / zai_cn /
// bigmodel. The plugin owns the file contents verbatim (StorageJSON echo).
func handleAuthParse(req pluginapi.AuthParseRequest) pluginapi.AuthParseResponse {
	var probe struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(req.RawJSON, &probe); err != nil {
		return pluginapi.AuthParseResponse{Handled: false}
	}
	provider := normalizeProviderID(probe.Type)
	if provider != identifierZai && provider != identifierZaiCn {
		return pluginapi.AuthParseResponse{Handled: false}
	}
	cred, err := parseCredential(req.RawJSON)
	if err != nil {
		hostLog("warn", "zcode plugin: skipping invalid auth file "+req.FileName+": "+err.Error(), nil)
		return pluginapi.AuthParseResponse{Handled: false}
	}
	cred.CreatedAt = coalesce(cred.CreatedAt, time.Now().UTC().Format(time.RFC3339))
	rt.upsertCredential(cred)
	fileName := req.FileName
	if fileName == "" {
		fileName = provider + ".json"
	}
	return pluginapi.AuthParseResponse{
		Handled: true,
		Auth: pluginapi.AuthData{
			Provider:    provider,
			ID:          provider + "/" + cred.APIKey,
			FileName:    fileName,
			Label:       credentialLabel(cred),
			StorageJSON: cred.storageJSON(),
			Metadata: map[string]any{
				"type":  provider,
				"label": credentialLabel(cred),
			},
		},
	}
}

func credentialLabel(cred *Credential) string {
	if cred.Label != "" {
		return cred.Label
	}
	switch cred.Type {
	case identifierZai:
		return "Z.AI Coding Plan"
	case identifierZaiCn:
		return "BigModel Coding Plan"
	}
	return "zcode"
}

func coalesce(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// handleLoginStart kicks off the server-mediated poll login.
func handleLoginStart(req pluginapi.AuthLoginStartRequest) (pluginapi.AuthLoginStartResponse, error) {
	provider := normalizeProviderID(req.Provider)
	if provider != identifierZai && provider != identifierZaiCn {
		return pluginapi.AuthLoginStartResponse{}, fmt.Errorf("unknown zcode provider %q (use zai or zai_cn)", req.Provider)
	}
	cfg := rt.config()
	loginURL, state, expires, err := startPollLogin(provider, cfg.AppVersion)
	if err != nil {
		hostLog("warn", "zcode plugin: login start failed: "+err.Error(), map[string]any{"provider": provider})
		return pluginapi.AuthLoginStartResponse{}, err
	}
	return pluginapi.AuthLoginStartResponse{
		Provider:  provider,
		URL:       loginURL,
		State:     state,
		ExpiresAt: expires,
		Metadata: map[string]any{
			"provider": provider,
		},
	}, nil
}

// handleLoginPoll performs one poll round per call; the management UI drives
// the cadence. On ready the OAuth token is resolved into the coding-plan
// credential (KeyResolver chain) and returned as the persisted auth.
func handleLoginPoll(req pluginapi.AuthLoginPollRequest) pluginapi.AuthLoginPollResponse {
	provider := normalizeProviderID(req.Provider)
	st, err := lookupLoginState(req.State)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: err.Error()}
	}
	if st.Provider != provider && provider != "" {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "login state provider mismatch"}
	}
	tokens, pending, err := pollLoginOnce(st)
	if pending {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending, Message: "waiting for authorization… open the login URL and approve access"}
	}
	if err != nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: err.Error()}
	}

	cred, err := resolveCodingPlanCredential(tokens.AccessToken, st.Provider, tokens.UserID, tokens.LinkedBigModel)
	if err != nil {
		hostLog("warn", "zcode plugin: coding-plan credential resolution failed: "+err.Error(), map[string]any{"provider": st.Provider})
		if rt.config().Plan == "start-plan" && tokens.JWT != "" {
			// Start-plan authenticates solely with the ZCode JWT from the OAuth
			// poll (mirroring Zcode2Api where API-key exchange is best-effort).
			fallbackID := orDefault(tokens.UserID, shortID(tokens.JWT))
			cred = &Credential{
				Type:   st.Provider,
				APIKey: fallbackID,
				UserID: tokens.UserID,
				Email:  orDefault(tokens.Email, tokens.UserID),
				Label:  credentialLabel(&Credential{Type: st.Provider}),
			}
		} else {
			return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: err.Error()}
		}
	}
	cred.JWT = tokens.JWT
	cred.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	cred.Email = pickAccountEmail(cred.Email, cred.UserID, resolveFullAccountEmail(st.Provider, tokens), tokens.Email)
	rt.upsertCredential(cred)

	display := orDefault(cred.Email, shortID(cred.APIKey))
	fileName := credentialFileName(st.Provider, cred)
	auth := pluginapi.AuthData{
		Provider:    st.Provider,
		ID:          st.Provider + "/" + cred.APIKey,
		FileName:    fileName,
		Label:       labelWithAccount(cred, display),
		StorageJSON: cred.storageJSON(),
		Metadata: map[string]any{
			"type":  st.Provider,
			"label": labelWithAccount(cred, display),
			"email": display,
		},
	}
	hostLog("info", "zcode plugin: login complete ("+st.Provider+")", map[string]any{"provider": st.Provider})
	return pluginapi.AuthLoginPollResponse{
		Status: pluginapi.AuthLoginStatusSuccess,
		Auth:   auth,
		Auths:  []pluginapi.AuthData{auth},
	}
}

// handleAuthRefresh: the zcode protocol has no refresh tokens — the poll JWT
// carries iat but no exp and the billing gateway does not reject by age; the
// apiKey.secret coding-plan credential is long-lived. Re-validate cheaply
// against the quota plane and re-emit the credential unchanged.
func handleAuthRefresh(req pluginapi.AuthRefreshRequest) pluginapi.AuthRefreshResponse {
	cred, err := parseCredential(req.StorageJSON)
	if err != nil {
		return pluginapi.AuthRefreshResponse{
			Auth:             pluginapi.AuthData{},
			NextRefreshAfter: time.Now().Add(24 * time.Hour),
		}
	}
	if ok := validateCredential(cred); ok {
		cred.LastRefresh = time.Now().UTC().Format(time.RFC3339)
		// Backfill the account email on legacy credentials (files created
		// before the email-enriched naming) — the host persists the updated
		// storage, so panel metadata catches up without a re-login.
		if strings.TrimSpace(cred.Email) == "" || cred.Email == cred.UserID {
			monitorHost := zaiBizHost
			if providerFamily(cred.Type) == "bigmodel" {
				monitorHost = "https://open.bigmodel.cn"
			}
			authForEmail := cred.credentialString()
			if providerFamily(cred.Type) == "bigmodel" && cred.OAuthAccessToken != "" {
				authForEmail = cred.OAuthAccessToken
			}
			if email := fetchAccountEmail(monitorHost, authForEmail); email != "" {
				cred.Email = email
				cred.Label = labelWithAccount(cred, email)
			}
		}
		rt.upsertCredential(cred)
		return pluginapi.AuthRefreshResponse{
			Auth: pluginapi.AuthData{
				Provider:    cred.Type,
				ID:          req.AuthID,
				StorageJSON: cred.storageJSON(),
				Metadata: map[string]any{
					"type":  cred.Type,
					"label": credentialLabel(cred),
				},
			},
			NextRefreshAfter: time.Now().Add(12 * time.Hour),
		}
	}
	// Upstream rejected the credential — keep it as-is; the executor will
	// surface the 401 and CPA rotation/cooldown handles the rest.
	return pluginapi.AuthRefreshResponse{
		Auth: pluginapi.AuthData{
			Provider:    cred.Type,
			ID:          req.AuthID,
			StorageJSON: req.StorageJSON,
			Metadata: map[string]any{
				"type":  cred.Type,
				"label": credentialLabel(cred),
			},
		},
		NextRefreshAfter: time.Now().Add(time.Hour),
	}
}

// validateCredential probes the appropriate plane (start-plan billing balance
// with JWT, or coding-plan quota/monitor plane).
func validateCredential(cred *Credential) bool {
	if cred.planType(rt.config().Plan) == "start-plan" && cred.JWT != "" {
		_, err := fetchBalanceEntries(rt.config(), cred.JWT)
		if err == nil {
			return true
		}
		// Only treat explicit auth rejection as invalid; transient errors keep
		// the credential alive.
		msg := strings.ToLower(err.Error())
		return !strings.Contains(msg, "http 401") && !strings.Contains(msg, "http 403")
	}
	monitorHost := zaiBizHost
	if providerFamily(cred.Type) == "bigmodel" {
		monitorHost = "https://open.bigmodel.cn"
	}
	req, err := http.NewRequest(http.MethodGet, monitorHost+"/api/monitor/usage/quota/limit", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", cred.credentialString())
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return true // network failure — don't kill the credential
	}
	defer resp.Body.Close()
	_ = readAllLimited(resp.Body, 64<<10)
	return resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden
}

// labelSeparator joins the base label and the account ("Z.AI Coding Plan — a@b.c").
const labelSeparator = " — "

// labelWithAccount appends the account to the base label. The host merges the
// login metadata label into the stored credential, so cred.Label may already
// carry an account suffix; it is dropped instead of stacking a second one.
func labelWithAccount(cred *Credential, account string) string {
	base, _, _ := strings.Cut(credentialLabel(cred), labelSeparator)
	return base + labelSeparator + account
}

// maxFileNameEmailLen keeps credential file names under the common 255-byte
// limit: the other components ("zcode-zai_cn-", "-<short id>", ".json") take
// at most 31 bytes, and sanitizeFileNameToken output is ASCII.
const maxFileNameEmailLen = 200

func credentialFileName(provider string, cred *Credential) string {
	parts := []string{"zcode", provider}
	if email := strings.TrimSpace(cred.Email); email != "" && email != cred.UserID {
		token := sanitizeFileNameToken(email)
		if len(token) > maxFileNameEmailLen {
			token = token[:maxFileNameEmailLen]
		}
		parts = append(parts, token)
	}
	parts = append(parts, sanitizeFileNameToken(shortID(orDefault(cred.UserID, cred.APIKey))))
	return strings.Join(parts, "-") + ".json"
}

func shortID(key string) string {
	id := strings.SplitN(key, ".", 2)[0]
	if len(id) > 12 {
		id = id[:12]
	}
	return strings.ToLower(id)
}
