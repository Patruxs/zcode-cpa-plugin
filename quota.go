package main

// QuotaProvider — feeds the management panel's per-provider quota cards
// ("like zcode-api"): GLM coding-plan usage windows (5h / weekly prompt
// windows + tool-call window from the monitor plane) and start-plan balance
// (claimed trial plans) from the billing plane.
//
//_FETCH uses the credential in the request (StorageJSON) so the panel can
// query each stored account. Coding-plan windows: Authorization = raw
// credentialString (NO Bearer prefix). Start-plan balance: Bearer JWT.

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const quotaMonitorPath = "/api/monitor/usage/quota/limit"

// monitorLimit mirrors QuotaCodingLimit (routes-quota.ts).
type monitorLimit struct {
	Type          string   `json:"type"`
	Unit          string   `json:"unit"`
	Total         *float64 `json:"number"`
	Used          *float64 `json:"usage"`
	Remaining     *float64 `json:"remaining"`
	Percentage    *float64 `json:"percentage"`
	NextResetTime *float64 `json:"next_reset_time"`
}

// balanceEntry mirrors QuotaBalanceEntry.
type balanceEntry struct {
	ShowName       string   `json:"show_name"`
	RemainingUnits *float64 `json:"remaining_units"`
	TotalUnits     *float64 `json:"total_units"`
	UsedUnits      *float64 `json:"used_units"`
	UnitType       string   `json:"unit_type"`
	ExpiresAt      *float64 `json:"expires_at"`
}

// monitorError carries the upstream biz code + message so callers can
// degrade gracefully (zcode-api semantics: coding-plane failures never kill
// the credits data — they degrade to null).
type monitorError struct {
	code int
	msg  string
}

func (e *monitorError) Error() string {
	if e.msg != "" {
		return fmt.Sprintf("rejected (code=%d): %s", e.code, e.msg)
	}
	return fmt.Sprintf("rejected (code=%d)", e.code)
}

// noCodingPlan reports the "当前用户不存在coding plan" family — the account
// simply has no GLM Coding Plan subscription (start-plan/weekend only).
func noCodingPlan(err error) bool {
	me, ok := err.(*monitorError)
	return ok && strings.Contains(me.msg, "coding plan")
}

// quotaIdentifier answers quota.identifier.
func quotaIdentifier() map[string]string {
	return map[string]string{"identifier": executorID}
}

// quotaDescribe answers quota.describe.
func quotaDescribe() pluginapi.QuotaDescribeResponse {
	return pluginapi.QuotaDescribeResponse{
		SupportedProviders: []string{identifierZai, identifierZaiCn},
		DisplayName:        "Z.AI / BigModel GLM Coding Plan",
		SupportsReset:      false,
	}
}

// quotaReset answers quota.reset — the upstream windows are server-managed.
func quotaReset() pluginapi.QuotaResetResponse {
	return pluginapi.QuotaResetResponse{Success: false, Message: "GLM usage windows are server-managed and cannot be reset"}
}

// quotaFetch answers quota.fetch for one credential.
func quotaFetch(req pluginapi.QuotaFetchRequest) (pluginapi.QuotaFetchResponse, error) {
	resp := pluginapi.QuotaFetchResponse{}
	if len(req.StorageJSON) == 0 {
		return resp, fmt.Errorf("quota fetch requires a stored credential")
	}
	cred, err := parseCredential(req.StorageJSON)
	if err != nil {
		return resp, fmt.Errorf("invalid zcode credential: %w", err)
	}
	cfg := rt.config()

	// Start-plan balance (billing plane) — the ONLY plane this card surfaces.
	// zcode-api's snapshot also reads the coding-plan monitor windows
	// (api.z.ai/api/monitor/usage/quota/limit, raw key.secret auth), but those
	// apply to PAID coding-plan subscribers; this account uses claimed
	// start-plan trials whose usage lives entirely in billing/balance. The
	// monitor plane is deliberately not consulted here — querying it on a
	// start-plan account answers 当前用户不存在coding plan (code 500) and only
	// ever produced noise on the card.
	if cred.JWT != "" {
		balances, err := fetchBalanceEntries(cfg, cred.JWT)
		if err != nil {
			return resp, fmt.Errorf("balance unavailable: %w", err)
		}
		if len(balances) > 0 {
			group := pluginapi.QuotaGroup{DisplayName: "Start-plan balance"}
			remainingTotal := 0.0
			for _, b := range balances {
				group.Buckets = append(group.Buckets, bucketFromBalance(b))
				if b.RemainingUnits != nil {
					remainingTotal += *b.RemainingUnits
				}
			}
			resp.Groups = append(resp.Groups, group)
			resp.Summary = append(resp.Summary, pluginapi.QuotaMetric{
				Key:   "start_plan_remaining",
				Label: "Start-plan credits remaining",
				Value: remainingTotal,
				Unit:  "credits",
			})
			resp.Subscription = &pluginapi.QuotaSubscription{Plan: startPlanTitle(balances)}
			return resp, nil
		}
	}

	// No claimed plan (balances empty / no JWT) — clean empty state mirroring
	// zcode-api's snapshot (balances: [], codingPlan: null). NO fabricated
	// zeros: the panel renders the plan line and nothing else.
	resp.Subscription = &pluginapi.QuotaSubscription{Plan: "No claimed plan"}
	return resp, nil
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// monitorQuotaData mirrors QuotaCodingPlan.
type monitorQuotaData struct {
	Level      string         `json:"level"`
	Limits     []monitorLimit `json:"limits"`
	ServerTime int64          `json:"server_time"`
}

func fetchMonitorQuota(host, credential string) (*monitorQuotaData, error) {
	req, err := http.NewRequest(http.MethodGet, host+quotaMonitorPath, nil)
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
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var env struct {
		Code int              `json:"code"`
		Msg  string           `json:"msg"`
		Data monitorQuotaData `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid JSON")
	}
	if env.Code != 0 && env.Code != 200 {
		return nil, &monitorError{code: env.Code, msg: env.Msg}
	}
	return &env.Data, nil
}

func fetchBalanceEntries(cfg *PluginConfig, jwt string) ([]balanceEntry, error) {
	url := fmt.Sprintf("%s/api/v1/zcode-plan/billing/balance?app_version=%s",
		strings.TrimRight(cfg.Claim.Origin, "/"), cfg.AppVersion)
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
		Code    int    `json:"code"`
		Success *bool  `json:"success"`
		Msg     string `json:"msg"`
		Data    struct {
			Balances []balanceEntry `json:"balances"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid JSON")
	}
	if (env.Success != nil && !*env.Success) || (env.Code != 0 && env.Code != 200) {
		return nil, fmt.Errorf("rejected: %s", env.Msg)
	}
	return env.Data.Balances, nil
}

// normalizeResetTime handles epoch seconds AND milliseconds (both seen live).
func normalizeResetTime(v float64) string {
	if v <= 0 {
		return ""
	}
	if v > 1e12 {
		return time.UnixMilli(int64(v)).UTC().Format(time.RFC3339)
	}
	return time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
}

func fval(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// bucketFromLimit maps one monitor window to a quota bucket.
func bucketFromLimit(limit monitorLimit, index int) *pluginapi.QuotaBucket {
	label := strings.TrimSpace(limit.Unit)
	if label == "" {
		label = strings.TrimSpace(limit.Type)
	}
	if label == "" {
		label = fmt.Sprintf("window %d", index+1)
	}
	description := fmt.Sprintf("%s (used", label)
	remaining := 1.0
	switch {
	case limit.Remaining != nil && limit.Total != nil && *limit.Total > 0:
		remaining = clamp01(*limit.Remaining / *limit.Total)
		description = fmt.Sprintf("%s: %.0f / %.0f used", label, fval(limit.Used), *limit.Total)
	case limit.Percentage != nil:
		remaining = clamp01(1 - *limit.Percentage/100)
		description = fmt.Sprintf("%s: %.0f%% used", label, *limit.Percentage)
	default:
		description = fmt.Sprintf("%s: unlimited", label)
	}
	return &pluginapi.QuotaBucket{
		Window:            label,
		RemainingFraction: remaining,
		ResetTime:         normalizeResetTime(fval(limit.NextResetTime)),
		Description:       description,
	}
}

// summaryFromLimit adds a summary metric for one window.
func summaryFromLimit(limit monitorLimit, index int) pluginapi.QuotaMetric {
	label := strings.TrimSpace(limit.Unit)
	if label == "" {
		label = strings.TrimSpace(limit.Type)
	}
	used := 0.0
	if limit.Used != nil {
		used = *limit.Used
	}
	return pluginapi.QuotaMetric{
		Key:   fmt.Sprintf("window_%d_used", index+1),
		Label: label + " used",
		Value: used,
		Unit:  "tokens",
	}
}

func bucketFromBalance(b balanceEntry) pluginapi.QuotaBucket {
	remaining := 1.0
	description := strings.TrimSpace(b.ShowName)
	if description == "" {
		description = orDefault(b.UnitType, "credits")
	}
	if b.RemainingUnits != nil && b.TotalUnits != nil && *b.TotalUnits > 0 {
		remaining = clamp01(*b.RemainingUnits / *b.TotalUnits)
		description = fmt.Sprintf("%s %s/%s", description, compactUnits(*b.RemainingUnits), compactUnits(*b.TotalUnits))
	} else if b.RemainingUnits != nil {
		description = fmt.Sprintf("%s %s", description, compactUnits(*b.RemainingUnits))
	}
	return pluginapi.QuotaBucket{
		Window:            orDefault(b.UnitType, "credits"),
		RemainingFraction: remaining,
		Description:       description,
	}
}

// startPlanTitle shows the latest balance expiry. Each expires_at is
// normalized first (seconds or milliseconds) so mixed units compare correctly.
func startPlanTitle(balances []balanceEntry) string {
	var latest time.Time
	for _, b := range balances {
		if b.ExpiresAt == nil {
			continue
		}
		ends, err := time.Parse(time.RFC3339, normalizeResetTime(*b.ExpiresAt))
		if err == nil && ends.After(latest) {
			latest = ends
		}
	}
	if latest.IsZero() {
		return "Start Plan"
	}
	return "Start Plan · ends " + latest.Format("2006-01-02 15:04") + " UTC"
}

func compactUnits(v float64) string {
	abs := math.Abs(v)
	for _, step := range []struct {
		size   float64
		suffix string
	}{{1e9, "B"}, {1e6, "M"}, {1e3, "K"}} {
		if abs >= step.size {
			return strconv.FormatFloat(math.Round(v/step.size*10)/10, 'f', -1, 64) + step.suffix
		}
	}
	return strconv.FormatFloat(math.Round(v), 'f', -1, 64)
}
