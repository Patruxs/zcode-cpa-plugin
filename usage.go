package main

// Usage integration.
//
// Two layers, mirroring how CPA tracks usage:
//
//  1. CPA core usage pipeline — every completion through the plugin executor
//     is already recorded by the host (model, tokens, latency, TTFT, failures)
//     and shown in the management panel. The plugin only needs to return a
//     UsageAttribution so records map to the right credential/provider.
//
//  2. Plugin-side aggregation — the usage_plugin capability receives a copy of
//     every UsageRecord (method usage.handle, fire-and-forget). We fold them
//     into per-credential/model/day counters and expose them via the /status
//     resource and the /v0/management/zcode/usage route, alongside the GLM
//     plan quota windows (5h/weekly) fetched from the monitor plane.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// usageKeyBucket aggregates one credential/model/day slice.
type usageBucket struct {
	Requests        int64   `json:"requests"`
	Failed          int64   `json:"failed"`
	InputTokens     int64   `json:"input_tokens"`
	OutputTokens    int64   `json:"output_tokens"`
	ReasoningTokens int64   `json:"reasoning_tokens"`
	CachedTokens    int64   `json:"cached_tokens"`
	TotalTokens     int64   `json:"total_tokens"`
	LatencyMS       float64 `json:"latency_ms_total"`
	TTFTMS          float64 `json:"ttft_ms_total"`
	Streams         int64   `json:"streams"`
	LastRequestAt   string  `json:"last_request_at,omitempty"`
	LastStatus      int     `json:"last_status,omitempty"`
}

// usageAggregator keeps per-credential counters. Keys: provider/apiKey → model
// → day → bucket. Days roll at UTC midnight; only usageDaysLookback are kept.
type usageAggregator struct {
	mu      sync.Mutex
	entries map[string]map[string]map[string]*usageBucket
	days    map[string]map[string][]string // credential → model → ordered day keys
}

const usageDaysLookback = 14

var usageStats = &usageAggregator{
	entries: map[string]map[string]map[string]*usageBucket{},
	days:    map[string]map[string][]string{},
}

func usageDay(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}

// credentialUsageKey mirrors credentialKey() but tolerates empty API keys.
func credentialUsageKey(authID, provider string) string {
	if authID != "" {
		return authID
	}
	if provider == "" {
		return "unknown"
	}
	return provider
}

// recordUsage folds one UsageRecord into the aggregate.
func recordUsage(rec *pluginapi.UsageRecord) {
	if rec == nil {
		return
	}
	key := credentialUsageKey(rec.AuthID, rec.Provider)
	model := strings.TrimSpace(rec.Model)
	if model == "" {
		model = "unknown"
	}
	day := usageDay(rec.RequestedAt)
	if rec.RequestedAt.IsZero() {
		day = usageDay(time.Now())
	}

	usageStats.mu.Lock()
	defer usageStats.mu.Unlock()

	models, ok := usageStats.entries[key]
	if !ok {
		models = map[string]map[string]*usageBucket{}
		usageStats.entries[key] = models
	}
	days, ok := models[model]
	if !ok {
		days = map[string]*usageBucket{}
		models[model] = days
	}
	bucket, ok := days[day]
	if !ok {
		bucket = &usageBucket{}
		days[day] = bucket
		ordered, ok := usageStats.days[key][model]
		if !ok {
			if usageStats.days[key] == nil {
				usageStats.days[key] = map[string][]string{}
			}
			ordered = nil
		}
		ordered = append(ordered, day)
		usageStats.days[key][model] = ordered
		// Trim old days: sort the day keys (ISO dates sort chronologically)
		// and drop the excess from the front so the most recent days survive.
		if len(ordered) > usageDaysLookback {
			sort.Strings(ordered)
			for _, old := range ordered[:len(ordered)-usageDaysLookback] {
				delete(days, old)
			}
			trimmed := append([]string(nil), ordered[len(ordered)-usageDaysLookback:]...)
			usageStats.days[key][model] = trimmed
		}
	}

	bucket.Requests++
	if rec.Failed {
		bucket.Failed++
		bucket.LastStatus = rec.Failure.StatusCode
	}
	detail := rec.Detail
	bucket.InputTokens += detail.InputTokens
	bucket.OutputTokens += detail.OutputTokens
	bucket.ReasoningTokens += detail.ReasoningTokens
	bucket.CachedTokens += detail.CachedTokens + detail.CacheReadTokens + detail.CacheCreationTokens
	bucket.TotalTokens += detail.TotalTokens
	bucket.LatencyMS += rec.Latency.Seconds() * 1000
	bucket.TTFTMS += rec.TTFT.Seconds() * 1000
	if rec.Stream {
		bucket.Streams++
	}
	bucket.LastRequestAt = time.Now().UTC().Format(time.RFC3339)
}

// usageSummaryJSON renders the aggregate for the management resources.
func usageSummaryJSON() []byte {
	usageStats.mu.Lock()
	defer usageStats.mu.Unlock()

	out := map[string]any{
		"lookback_days": usageDaysLookback,
		"generated_at":  time.Now().UTC().Format(time.RFC3339),
	}
	accounts := make([]map[string]any, 0, len(usageStats.entries))
	for key, models := range usageStats.entries {
		total := &usageBucket{}
		modelOut := map[string]*usageBucket{}
		for model, days := range models {
			for _, bucket := range days {
				modelTotal := modelOut[model]
				if modelTotal == nil {
					modelTotal = &usageBucket{}
					modelOut[model] = modelTotal
				}
				mergeBucket(modelTotal, bucket)
				mergeBucket(total, bucket)
			}
		}
		entry := map[string]any{
			"credential": key,
			"total":      total,
			"models":     modelOut,
		}
		accounts = append(accounts, entry)
	}
	out["accounts"] = accounts
	raw, _ := json.MarshalIndent(out, "", "  ")
	return raw
}

func mergeBucket(dst, src *usageBucket) {
	dst.Requests += src.Requests
	dst.Failed += src.Failed
	dst.InputTokens += src.InputTokens
	dst.OutputTokens += src.OutputTokens
	dst.ReasoningTokens += src.ReasoningTokens
	dst.CachedTokens += src.CachedTokens
	dst.TotalTokens += src.TotalTokens
	dst.LatencyMS += src.LatencyMS
	dst.TTFTMS += src.TTFTMS
	dst.Streams += src.Streams
	if src.LastRequestAt > dst.LastRequestAt {
		dst.LastRequestAt = src.LastRequestAt
	}
	if src.LastStatus != 0 {
		dst.LastStatus = src.LastStatus
	}
}

// executorAttribution builds the UsageAttribution CPA needs to map usage
// records to this provider's credential.
func executorAttribution(req pluginapi.ExecutorRequest, cred *Credential) *pluginapi.UsageAttribution {
	if cred == nil {
		return nil
	}
	return &pluginapi.UsageAttribution{
		AuthIndex: req.AuthID,
		AuthType:  "oauth",
		Source:    credentialLabel(cred),
	}
}

// handleUsageRecord decodes the usage.handle request and folds the record.
func handleUsageRecord(request []byte) error {
	var rec pluginapi.UsageRecord
	if err := json.Unmarshal(request, &rec); err != nil {
		return fmt.Errorf("decode usage record: %w", err)
	}
	recordUsage(&rec)
	return nil
}
