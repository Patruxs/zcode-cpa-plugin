package main

// Anthropic body transforms — port of zcode-api src/proxy/body-transformer.ts:
//   - metadata.user_id injection (always, provider-gated only)
//   - two-phase cache_control (clear on non-system messages, mark last block
//     of the last non-system message)
//   - start-plan: replace `system` with the ZCode gateway preamble (the
//     gateway rejects requests without the identity blocks with 3012) and
//     prepend the `<system-reminder>` date user turn.

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed assets/zcode_system.json
var zcodeSystemAsset []byte

type zcodeSystemData struct {
	CliPrefix       string   `json:"cliPrefix"`
	StableSections  []string `json:"stableSections"`
	DynamicSections struct {
		DynamicBehavior   string `json:"dynamicBehavior"`
		ContextManagement string `json:"contextManagement"`
		FinishingWork     string `json:"finishingWork"`
	} `json:"dynamicSections"`
	CurrentDate struct {
		Line string `json:"line"`
	} `json:"currentDate"`
	SystemReminder struct {
		Open  string `json:"open"`
		Close string `json:"close"`
	} `json:"systemReminder"`
}

// canonicalModelMap maps lowercase client model IDs to ZCode canonical billing IDs
// (matching Zcode2Api modelNameMap).
var canonicalModelMap = map[string]string{
	"glm-5.4":       "GLM-5.4",
	"glm-5.3":       "GLM-5.3",
	"glm-5.3-flash": "GLM-5.3-Flash",
	"glm-5.2":       "GLM-5.2",
	"glm-5-turbo":   "GLM-5-Turbo",
	"glm-turbo":     "GLM-5-Turbo",
	"glm-5.1":       "GLM-5.1",
	"glm-4.7":       "GLM-4.7",
}

func loadZcodeSystem() *zcodeSystemData {
	data := &zcodeSystemData{}
	_ = json.Unmarshal(zcodeSystemAsset, data)
	return data
}

// transformAnthropicBody applies all anthropic-plane mutations in-place and
// returns the re-serialized body. Parsing failure returns the input untouched
// (fail-open, like transformRequestBody).
func transformAnthropicBody(payload []byte, plan string, metadataUserID string) []byte {
	var obj map[string]any
	if err := json.Unmarshal(payload, &obj); err != nil || obj == nil {
		return payload
	}
	modified := false
	if plan == "start-plan" {
		modified = applyStartPlanModelAndLimits(obj) || modified
		modified = applyStartPlanSystem(obj) || modified
		modified = normalizeMessageStringContents(obj) || modified
		modified = remapClaudeThinking(obj) || modified
	}
	modified = applyAnthropicCacheControl(obj) || modified
	if metadataUserID != "" {
		modified = applyAnthropicUserId(obj, metadataUserID) || modified
	}
	if !modified {
		return payload
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return payload
	}
	return out
}

func applyStartPlanModelAndLimits(body map[string]any) bool {
	modified := false
	if m, ok := body["model"].(string); ok && strings.TrimSpace(m) != "" {
		if mapped, ok := canonicalModelMap[strings.ToLower(strings.TrimSpace(m))]; ok && mapped != m {
			body["model"] = mapped
			modified = true
		}
	}
	if mt, ok := body["max_tokens"].(float64); ok && mt > 131072 {
		body["max_tokens"] = 131072
		modified = true
	}
	return modified
}

func normalizeMessageStringContents(body map[string]any) bool {
	messages, ok := body["messages"].([]any)
	if !ok {
		return false
	}
	modified := false
	for _, raw := range messages {
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if cs, ok := msg["content"].(string); ok {
			msg["content"] = []any{map[string]any{
				"type": "text",
				"text": cs,
			}}
			modified = true
		}
	}
	return modified
}

func remapClaudeThinking(body map[string]any) bool {
	modified := false
	if thinking, ok := body["thinking"].(map[string]any); ok {
		if t, ok := thinking["type"].(string); ok && strings.EqualFold(t, "adaptive") {
			thinking["type"] = "enabled"
			modified = true
		}
	}
	if oc, ok := body["output_config"].(map[string]any); ok {
		if effort, ok := oc["effort"].(string); ok {
			mapped := effort
			switch strings.ToLower(strings.TrimSpace(effort)) {
			case "medium":
				mapped = "high"
			case "xhigh", "extra":
				mapped = "max"
			}
			if mapped != effort {
				oc["effort"] = mapped
				modified = true
			}
		}
	}
	return modified
}

func isPlainObject(v any) bool {
	m, ok := v.(map[string]any)
	return ok && m != nil
}

// applyAnthropicCacheControl — phase 1 clears stale markers on non-system
// messages; phase 2 marks the last block of the LAST non-system message.
func applyAnthropicCacheControl(body map[string]any) bool {
	messages, ok := body["messages"].([]any)
	if !ok || len(messages) == 0 {
		return false
	}
	cleaned := false
	for _, raw := range messages {
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := msg["role"].(string); role == "system" {
			continue
		}
		blocks, ok := msg["content"].([]any)
		if !ok {
			continue
		}
		for _, braw := range blocks {
			if block, ok := braw.(map[string]any); ok {
				if _, present := block["cache_control"]; present {
					delete(block, "cache_control")
					cleaned = true
				}
			}
		}
	}
	for i := len(messages) - 1; i >= 0; i-- {
		msg, ok := messages[i].(map[string]any)
		if !ok {
			continue
		}
		if role, _ := msg["role"].(string); role == "system" {
			continue
		}
		switch content := msg["content"].(type) {
		case string:
			msg["content"] = []any{map[string]any{
				"type":          "text",
				"text":          content,
				"cache_control": map[string]any{"type": "ephemeral"},
			}}
			return true
		case []any:
			if len(content) == 0 {
				return cleaned
			}
			if last, ok := content[len(content)-1].(map[string]any); ok {
				if _, present := last["cache_control"]; !present {
					last["cache_control"] = map[string]any{"type": "ephemeral"}
					return true
				}
				return cleaned
			}
			return cleaned
		default:
			return cleaned
		}
	}
	return cleaned
}

// applyAnthropicUserId injects metadata.user_id when not already set.
func applyAnthropicUserId(body map[string]any, userID string) bool {
	existing, _ := body["metadata"].(map[string]any)
	if existing != nil {
		if v, _ := existing["user_id"].(string); v == userID {
			return false
		}
	}
	merged := map[string]any{}
	for k, v := range existing {
		merged[k] = v
	}
	merged["user_id"] = userID
	body["metadata"] = merged
	return true
}

// buildStartPlanSystem mirrors ZCode 4.0.0 mac_ping_system.json: always the
// 3-block shape (cliPrefix plain; stable block ephemeral; block 3 carries
// dynamicBehavior + contextManagement + finishingWork + optional client
// instructions, ephemeral).
func buildStartPlanSystem(existingSystem any) []map[string]any {
	data := loadZcodeSystem()
	stable := joinStrings(data.StableSections, "\n\n")
	var dynParts []string
	if t := trimSpace(data.DynamicSections.DynamicBehavior); t != "" {
		dynParts = append(dynParts, t)
	}
	if t := trimSpace(data.DynamicSections.ContextManagement); t != "" {
		dynParts = append(dynParts, t)
	}
	if t := trimSpace(data.DynamicSections.FinishingWork); t != "" {
		dynParts = append(dynParts, t)
	}
	dynamic := ""
	if len(dynParts) > 0 {
		dynamic = "\n\n" + joinStrings(dynParts, "\n\n")
	}
	custom := customSystemText(existingSystem)
	if custom != "" {
		if dynamic != "" {
			dynamic += "\n\n# Client instructions\n" + custom
		} else {
			dynamic = "\n\n" + custom
		}
	}
	return []map[string]any{
		{"type": "text", "text": data.CliPrefix},
		{"type": "text", "text": stable, "cache_control": map[string]any{"type": "ephemeral"}},
		{"type": "text", "text": dynamic, "cache_control": map[string]any{"type": "ephemeral"}},
	}
}

// customSystemText mirrors takeClientSystemTexts: string input trimmed as-is;
// array input → text blocks' text joined with "\n\n" (dropping billing headers).
func customSystemText(system any) string {
	switch v := system.(type) {
	case string:
		t := trimSpace(v)
		if strings.HasPrefix(t, "x-anthropic-billing-header:") {
			return ""
		}
		return t
	case []any:
		var parts []string
		for _, item := range v {
			if block, ok := item.(map[string]any); ok {
				if t, ok := block["text"].(string); ok {
					trimmed := trimSpace(t)
					if trimmed != "" && !strings.HasPrefix(trimmed, "x-anthropic-billing-header:") {
						parts = append(parts, trimmed)
					}
				}
			}
		}
		return trimSpace(joinStrings(parts, "\n\n"))
	default:
		return ""
	}
}

func joinStrings(parts []string, sep string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += sep
		}
		out += p
	}
	return out
}

func trimSpace(v string) string {
	start, end := 0, len(v)
	for start < end && isSpaceByte(v[start]) {
		start++
	}
	for end > start && isSpaceByte(v[end-1]) {
		end--
	}
	return v[start:end]
}

func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// applyStartPlanSystem replaces the system field with ZCode 4.0.0's 3 identity
// blocks and strips client cache_control on tools (matching Zcode2Api).
func applyStartPlanSystem(body map[string]any) bool {
	body["system"] = buildStartPlanSystem(body["system"])
	if tools, ok := body["tools"].([]any); ok {
		for _, traw := range tools {
			if tool, ok := traw.(map[string]any); ok {
				delete(tool, "cache_control")
			}
		}
	}
	return true
}

func replaceOnce(s, old, new string) string {
	idx := indexOf(s, old)
	if idx < 0 {
		return s
	}
	return s[:idx] + new + s[idx+len(old):]
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
