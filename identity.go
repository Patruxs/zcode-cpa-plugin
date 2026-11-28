package main

// Identity + trace headers — Go port of zcode-api src/proxy/identity.ts
// (buildLlmIdentityHeaders, bundle `g6n`) and src/proxy/trace-headers.ts.

import (
	"crypto/sha256"
	"fmt"
	"os"
	"runtime"
	"strings"
)

const (
	defaultClientPlatform   = "darwin"
	defaultClientArch       = "x64"
	defaultClientTimezone   = "Europe/Berlin"
	defaultChatOSVersion    = "21.6.0"
	defaultBillingOSVersion = "Darwin Kernel Version 21.6.0: Mon Jun 24 00:56:10 PDT 2024; root:xnu-8020.240.18.709.2~1/RELEASE_X86_64"
)

// identityValues mirrors resolveIdentityValues.
type identityValues struct {
	appVersion     string
	platform       string
	arch           string
	release        string
	releaseChannel string
	sourceTitle    string
	refererOrigin  string
	clientLanguage string
	clientTimezone string
	deviceMid      string
}

func normalizePrintableHeaderValue(v string) string {
	if v == "" {
		return ""
	}
	for _, r := range v {
		if r < 0x20 || r > 0x7e {
			return ""
		}
	}
	return v
}

func normalizeOsCategory(platform string) string {
	switch platform {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	case "linux":
		return "linux"
	default:
		return "unknown"
	}
}

func resolveIdentityValues() identityValues {
	cfg := rt.config()
	platform := normalizePrintableHeaderValue(os.Getenv("ZCODE_IDENTITY_PLATFORM"))
	if platform == "" {
		platform = defaultClientPlatform
	}
	arch := normalizePrintableHeaderValue(os.Getenv("ZCODE_IDENTITY_ARCH"))
	if arch == "" {
		arch = defaultClientArch
	}
	release := normalizePrintableHeaderValue(os.Getenv("ZCODE_IDENTITY_RELEASE"))
	if release == "" {
		release = normalizePrintableHeaderValue(hostOSRelease())
	}
	releaseChannel := normalizePrintableHeaderValue(os.Getenv("ZCODE_IDENTITY_RELEASE_CHANNEL"))
	if releaseChannel == "" {
		releaseChannel = cfg.ReleaseChannel
		if strings.EqualFold(strings.TrimSpace(os.Getenv("ZCODE_ENV")), "test") {
			releaseChannel = "test"
		}
	}
	return identityValues{
		appVersion:     cfg.AppVersion,
		platform:       platform,
		arch:           arch,
		release:        release,
		releaseChannel: releaseChannel,
		sourceTitle:    cfg.SourceTitle,
		refererOrigin:  cfg.RefererOrigin,
		clientLanguage: "en-US",
		clientTimezone: hostTimezone(),
		deviceMid:      rt.deviceID(),
	}
}

// buildLlmIdentityHeaders — X-Device-Mid is NEVER sent on the LLM plane.
func buildLlmIdentityHeaders() [][2]string {
	v := resolveIdentityValues()
	ua := "ZCode/" + orUnknown(v.appVersion)
	pairs := [][2]string{
		{"HTTP-Referer", v.refererOrigin},
		{"User-Agent", ua},
	}
	if v.appVersion != "" {
		pairs = append(pairs, [2]string{"X-ZCode-App-Version", v.appVersion})
	}
	pairs = append(pairs,
		[2]string{"X-Title", "Z Code@" + orUnknown(v.sourceTitle)},
		[2]string{"X-Release-Channel", v.releaseChannel},
		[2]string{"X-Client-Language", orUnknown(v.clientLanguage)},
		[2]string{"X-Client-Timezone", orUnknown(v.clientTimezone)},
		[2]string{"X-ZCode-Agent", "glm"},
	)
	if v.platform != "" && v.arch != "" {
		pairs = append(pairs, [2]string{"X-Platform", v.platform + "-" + v.arch})
	}
	pairs = append(pairs, [2]string{"X-Os-Category", normalizeOsCategory(v.platform)})
	if v.release != "" {
		pairs = append(pairs, [2]string{"X-Os-Version", v.release})
	}
	return pairs
}

func orUnknown(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown"
	}
	return v
}

// session header detection — mirrors client-session.ts inbound header list.
var sessionHeaderNames = []string{
	"X-Opencode-Session",
	"X-Claude-Code-Session-Id",
	"Claude-Code-Session-Id",
	"X-Vscode-Sessionid",
	"X-Session-Id",
	"X-Parent-Session-Id",
	"Helicone-Session-Id",
}

func detectInboundSession(headers map[string][]string) string {
	for _, name := range sessionHeaderNames {
		for k, vs := range headers {
			if strings.EqualFold(k, name) {
				for _, v := range vs {
					if strings.TrimSpace(v) != "" {
						return strings.TrimSpace(v)
					}
				}
			}
		}
	}
	return ""
}

// stripHeaderInternalPrefixes removes sess_/subagent_agent_/query_ internal
// prefixes (trace-headers.ts).
func stripHeaderInternalPrefixes(value string) string {
	out := value
	for _, prefix := range []string{"sess_", "subagent_agent_", "query_"} {
		if strings.HasPrefix(out, prefix) && len(out) > len(prefix) {
			out = out[len(prefix):]
		}
	}
	return out
}

// buildTraceHeaders mirrors ZCode 4.0.0 chatheaders.go.
func buildTraceHeaders(sessionID string) [][2]string {
	requestID := newUUID()
	traceID := newUUID()
	queryID := newUUID()
	pairs := [][2]string{
		{"x-query-id", stripHeaderInternalPrefixes(queryID)},
		{"x-session-id", stripHeaderInternalPrefixes(sessionID)},
		{"x-request-id", requestID},
		{"x-zcode-query-source", "main_turn"},
		{"x-zcode-session-type", "main"},
		{"x-zcode-trace-id", traceID},
	}
	return pairs
}

// sessionIDForDevice returns a deterministic UUIDv4-shaped session ID bound to
// deviceMid (matching Zcode2Api store.SessionIDFor).
func sessionIDForDevice(deviceMid string) string {
	if strings.TrimSpace(deviceMid) == "" {
		return newUUID()
	}
	sum := sha256.Sum256([]byte("zcode-session:" + deviceMid))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// buildAnthropicMetadataUserId — every anthropic-kind request carries it.
func buildAnthropicMetadataUserId(deviceMid, sessionID string) string {
	return fmt.Sprintf(`{"device_id":%q,"account_uuid":"","session_id":%q}`, deviceMid, stripHeaderInternalPrefixes(sessionID))
}

func goPlatform() string { return runtime.GOOS }

func goArch() string { return runtime.GOARCH }

// hostOSRelease defaults to ZCode 4.0.0 macOS chat kernel release ("21.6.0").
func hostOSRelease() string {
	if v := os.Getenv("ZCODE_OS_RELEASE"); v != "" {
		return v
	}
	return defaultChatOSVersion
}

func hostTimezone() string {
	if tz := os.Getenv("ZCODE_CLIENT_TIMEZONE"); tz != "" {
		return tz
	}
	return defaultClientTimezone
}

// buildContextIdentityHeaders — the billing/claim-plane builder matching
// Zcode2Api billingHeaders (Darwin kernel version, Accept, sec-fetch-mode,
// X-Device-Mid, no X-ZCode-Agent).
func buildContextIdentityHeaders() [][2]string {
	v := resolveIdentityValues()
	billingRelease := defaultBillingOSVersion
	if envRel := normalizePrintableHeaderValue(os.Getenv("ZCODE_IDENTITY_RELEASE")); envRel != "" {
		billingRelease = envRel
	}
	pairs := make([][2]string, 0, 16)
	pairs = append(pairs,
		[2]string{"Accept", "*/*"},
		[2]string{"Accept-Language", "*"},
		[2]string{"User-Agent", "ZCode/" + orUnknown(v.appVersion)},
		[2]string{"HTTP-Referer", v.refererOrigin},
		[2]string{"X-Title", "Z Code@" + orUnknown(v.sourceTitle)},
	)
	if v.appVersion != "" {
		pairs = append(pairs, [2]string{"X-ZCode-App-Version", v.appVersion})
	}
	if v.platform != "" && v.arch != "" {
		pairs = append(pairs, [2]string{"X-Platform", v.platform + "-" + v.arch})
	}
	pairs = append(pairs, [2]string{"X-Release-Channel", v.releaseChannel})
	pairs = append(pairs,
		[2]string{"X-Client-Language", orUnknown(v.clientLanguage)},
		[2]string{"X-Client-Timezone", orUnknown(v.clientTimezone)},
	)
	if v.platform != "" {
		pairs = append(pairs, [2]string{"X-Os-Category", normalizeOsCategory(v.platform)})
	}
	if billingRelease != "" {
		pairs = append(pairs, [2]string{"X-Os-Version", billingRelease})
	}
	if v.deviceMid != "" {
		pairs = append(pairs, [2]string{"X-Device-Mid", v.deviceMid})
	}
	pairs = append(pairs,
		[2]string{"x-request-id", newUUID()},
		[2]string{"sec-fetch-mode", "cors"},
	)
	return pairs
}
