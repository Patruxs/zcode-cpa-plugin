package main

// Upstream URL + header assembly — port of zcode-api src/proxy/upstream.ts
// (buildUpstreamURL, buildAuthHeaders, buildUpstreamHeaderPairs).

import (
	"net/http"
	"strings"
)

// Provider endpoint bases (providers.ts).
const (
	zaiAnthropicBase       = "https://api.z.ai/api/anthropic"
	bigmodelAnthropicBase  = "https://open.bigmodel.cn/api/anthropic"
	startPlanAnthropicBase = "https://zcode.z.ai/api/v1/zcode-plan"
)

const anthropicVersionHeader = "2023-06-01"
const defaultAnthropicBetaHeader = "mid-conversation-system-2026-04-07"

// anthropicSDKUA mirrors ZCode 4.0.0 chat UA suffix (Zcode2Api config.ChatUASuffix).
const anthropicSDKUA = " ai-sdk/provider-utils/4.0.27 runtime/node.js/24"

// buildUpstreamURL returns the anthropic-messages endpoint for the credential
// family + plan.
func buildUpstreamURL(cred *Credential, plan string) string {
	switch plan {
	case "start-plan":
		// Anthropic-messages gateway used by the live ZCode desktop client for
		// start-plan (incl. claimed trial plans). The legacy OpenAI route
		// returns 404 since the 2026-08-28 rollout.
		return startPlanAnthropicBase + "/anthropic/v1/messages"
	default:
		if providerFamily(cred.Type) == "bigmodel" {
			return bigmodelAnthropicBase + "/v1/messages"
		}
		return zaiAnthropicBase + "/v1/messages"
	}
}

// appendHeader adds a pair, joining duplicates with ", " like Go's Header.Add
// semantics are not required here — the wire wants one value per header; the
// zcode-api ordered pairs never duplicate.
func headerMapFromPairs(pairs [][2]string) map[string][]string {
	headers := make(map[string][]string, len(pairs))
	for _, p := range pairs {
		key := http.CanonicalHeaderKey(p[0])
		headers[key] = append(headers[key], p[1])
	}
	return headers
}

// buildBaseHeaderPairs assembles identity + trace + auth + anthropic-version
// + forwarding pairs in the zcode-api order.
func buildBaseHeaderPairs(cred *Credential, plan, sessionID string, clientHeaders map[string][]string) [][2]string {
	// identity headers (LLM plane) + SDK UA suffix
	identity := buildLlmIdentityHeaders()
	pairs := make([][2]string, 0, len(identity)+12)
	for _, p := range identity {
		if strings.EqualFold(p[0], "User-Agent") {
			pairs = append(pairs, [2]string{p[0], p[1] + anthropicSDKUA})
			continue
		}
		pairs = append(pairs, p)
	}

	// trace headers (request/trace ids + session)
	pairs = append(pairs, buildTraceHeaders(sessionID)...)

	// auth headers
	switch {
	case plan == "start-plan":
		pairs = append(pairs,
			[2]string{"Authorization", "Bearer " + cred.JWT},
			[2]string{"x-api-key", cred.JWT},
			[2]string{"anthropic-version", anthropicVersionHeader},
		)
	default:
		credStr := cred.credentialString()
		if signer := rt.signerFor(); signer != nil {
			credStr = signer.codingPlanAuthToken(cred)
		}
		pairs = append(pairs,
			[2]string{"x-api-key", credStr},
			[2]string{"Authorization", "Bearer " + credStr},
			[2]string{"anthropic-version", anthropicVersionHeader},
		)
	}

	// fixed content pair + client anthropic-beta passthrough (ZCode 4.0.0 default)
	pairs = append(pairs, [2]string{"Content-Type", "application/json"})
	beta := firstHeader(clientHeaders, "anthropic-beta")
	if beta == "" && plan == "start-plan" {
		beta = defaultAnthropicBetaHeader
	}
	if beta != "" {
		pairs = append(pairs, [2]string{"anthropic-beta", beta})
	}
	return pairs
}

func firstHeader(headers map[string][]string, name string) string {
	for k, vs := range headers {
		if strings.EqualFold(k, name) {
			for _, v := range vs {
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	return ""
}
