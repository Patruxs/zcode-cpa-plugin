package main

// Management API surface — a small status/quota resource under
// /v0/resource/plugins/zcode/... plus /v0/management/zcode/... routes.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// managementRegistration — routes only, NO resource/menu entries: the
// management-panel sidebar stays free of "zcode" items (per-card quota comes
// from the QuotaProvider capability instead).
func managementRegistration() managementRegistrationResponse {
	return managementRegistrationResponse{
		Routes: []pluginapi.ManagementRoute{
			{Method: http.MethodGet, Path: "/zcode/status", Description: "Zcode plugin status: credentials, plan mode, claim scheduler state."},
			{Method: http.MethodGet, Path: "/zcode/usage", Description: "Zcode plugin usage: aggregated per-credential usage counters."},
			{Method: http.MethodGet, Path: "/zcode/quota", Description: "Zcode plugin quota: billing balance + coding-plan usage windows."},
		},
	}
}

type managementRegistrationResponse struct {
	Routes    []pluginapi.ManagementRoute `json:"routes,omitempty"`
	Resources []pluginapi.ResourceRoute   `json:"resources,omitempty"`
}

// handleManagement serves /status and /quota.
// normalizeManagementPath folds host-provided request paths (the host passes
// the FULL request URL path) onto the plugin's short route names.
func normalizeManagementPath(raw string) string {
	p := strings.TrimSpace(raw)
	for _, prefix := range []string{
		"/v0/resource/plugins/" + pluginName,
		"/v8/resource/plugins/" + pluginName,
		"/v0/management/" + pluginName,
		"/v8/management/" + pluginName,
		"/plugins/" + pluginName,
	} {
		if strings.HasPrefix(p, prefix) {
			p = strings.TrimPrefix(p, prefix)
			break
		}
	}
	return strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/")
}

func handleManagement(req pluginapi.ManagementRequest) (pluginapi.ManagementResponse, error) {
	switch normalizeManagementPath(req.Path) {
	case "status", "":
		return pluginapi.ManagementResponse{
			StatusCode: http.StatusOK,
			Headers:    http.Header{"Content-Type": []string{"application/json"}},
			Body:       statusJSON(),
		}, nil
	case "usage":
		return pluginapi.ManagementResponse{
			StatusCode: http.StatusOK,
			Headers:    http.Header{"Content-Type": []string{"application/json"}},
			Body:       usageSummaryJSON(),
		}, nil
	case "quota":
		body, err := quotaJSON()
		if err != nil {
			return pluginapi.ManagementResponse{StatusCode: http.StatusBadGateway, Body: []byte(err.Error())}, nil
		}
		return pluginapi.ManagementResponse{
			StatusCode: http.StatusOK,
			Headers:    http.Header{"Content-Type": []string{"application/json"}},
			Body:       body,
		}, nil
	default:
		return pluginapi.ManagementResponse{StatusCode: http.StatusNotFound, Body: []byte("unknown zcode management path")}, nil
	}
}

func statusJSON() []byte {
	cfg := rt.config()
	creds := rt.credentialsSnapshot()
	loginIDs := make([]string, 0, 2)
	for _, e := range configuredLoginEntries() {
		loginIDs = append(loginIDs, e.ID)
	}
	out := map[string]any{
		"plugin":          pluginName,
		"version":         pluginVersion,
		"plan":            cfg.Plan,
		"app_version":     cfg.AppVersion,
		"device_mid":      rt.deviceID(),
		"credentials":     len(creds),
		"providers":       loginIDs,
		"login_providers": cfg.LoginProviders,
		"models":          []string{"glm-5.3", "glm-5.3-flash"},
		"claim":           cfg.Claim,
		"captcha": map[string]any{
			"enabled":      cfg.Captcha.enabled(),
			"solver_found": captchaMgr.solverAvailable(),
			"pool_size":    cfg.Captcha.PoolSize,
		},
		"generated_at": time.Now().UTC().Format(time.RFC3339),
	}
	list := make([]map[string]any, 0, len(creds))
	for _, c := range creds {
		list = append(list, map[string]any{
			"provider":     c.Type,
			"api_key":      maskKey(c.APIKey),
			"has_secret":   c.Secret != "",
			"has_jwt":      c.JWT != "",
			"plan":         c.planType(cfg.Plan),
			"last_refresh": c.LastRefresh,
		})
	}
	out["credential_list"] = list
	raw, _ := json.MarshalIndent(out, "", "  ")
	return raw
}

func maskKey(key string) string {
	if len(key) <= 12 {
		return key
	}
	return key[:8] + "…" + key[len(key)-4:]
}

// quotaJSON aggregates the two quota planes (routes-quota.ts):
//   - credits: GET zcode.z.ai/api/v1/zcode-plan/billing/balance (Bearer jwt)
//   - coding:  GET {api.z.ai|open.bigmodel.cn}/api/monitor/usage/quota/limit
//     (Authorization = raw credentialString, NO Bearer)
func quotaJSON() ([]byte, error) {
	cfg := rt.config()
	platform := hostPlatform()
	results := make([]map[string]any, 0)
	for _, cred := range rt.credentialsSnapshot() {
		entry := map[string]any{"provider": cred.Type, "api_key": maskKey(cred.APIKey)}
		if cred.JWT != "" {
			if balance, err := fetchBalance(cfg, cred.JWT, platform); err == nil {
				entry["balance"] = balance
			} else {
				entry["balance_error"] = err.Error()
			}
		}
		if cred.APIKey != "" {
			monitorHost := zaiBizHost
			if providerFamily(cred.Type) == "bigmodel" {
				monitorHost = "https://open.bigmodel.cn"
			}
			if usage, err := fetchUsageLimit(monitorHost, cred.credentialString()); err == nil {
				entry["usage"] = usage
			} else {
				entry["usage_error"] = err.Error()
			}
		}
		results = append(results, entry)
	}
	raw, _ := json.MarshalIndent(map[string]any{"accounts": results, "generated_at": time.Now().UTC().Format(time.RFC3339)}, "", "  ")
	return raw, nil
}

func hostPlatform() string {
	v := resolveIdentityValues()
	if v.platform != "" && v.arch != "" {
		return v.platform + "-" + v.arch
	}
	return defaultClientPlatform + "-" + defaultClientArch
}

func fetchBalance(cfg *PluginConfig, jwt, platform string) (any, error) {
	url := fmt.Sprintf("%s/api/v1/zcode-plan/billing/balance?app_version=%s", strings.TrimRight(cfg.Claim.Origin, "/"), cfg.AppVersion)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for _, p := range buildContextIdentityHeaders() {
		req.Header.Set(p[0], p[1])
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	var env struct {
		Code    int             `json:"code"`
		Success *bool           `json:"success"`
		Msg     string          `json:"msg"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("balance returned invalid JSON (HTTP %d)", resp.StatusCode)
	}
	if (env.Success != nil && !*env.Success) || (env.Code != 0 && env.Code != 200) {
		return nil, fmt.Errorf("balance rejected: %s", env.Msg)
	}
	var data struct {
		Balances []map[string]any `json:"balances"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return data.Balances, nil
}

func fetchUsageLimit(monitorHost, credential string) (any, error) {
	req, err := http.NewRequest(http.MethodGet, monitorHost+"/api/monitor/usage/quota/limit", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", credential)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	var env struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("usage returned invalid JSON (HTTP %d)", resp.StatusCode)
	}
	if env.Code != 0 && env.Code != 200 {
		return nil, fmt.Errorf("usage rejected (code=%d)", env.Code)
	}
	return json.RawMessage(env.Data), nil
}
