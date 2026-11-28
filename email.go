package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

var chatAccountHosts = map[string]string{
	identifierZai:   "https://chat.z.ai",
	identifierZaiCn: "https://zchat.z.ai",
}

// isAccountEmail accepts any non-guest address, including server-masked ones
// (ab****yz@example.com).
func isAccountEmail(v string) bool {
	v = strings.TrimSpace(v)
	at := strings.LastIndex(v, "@")
	if at <= 0 || at == len(v)-1 || strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	return !strings.HasSuffix(strings.ToLower(v), "@guest.com")
}

func isFullEmail(v string) bool {
	return isAccountEmail(v) && !strings.Contains(v, "*")
}

// pickAccountEmail chooses the credential email at login: the resolved full
// address, else the resolver's value, else the (possibly masked) poll address,
// and only then the resolver's user-id fallback.
func pickAccountEmail(current, userID, full, poll string) string {
	if full != "" {
		return full
	}
	if current != "" && current != userID {
		return current
	}
	if isAccountEmail(poll) {
		return strings.TrimSpace(poll)
	}
	return current
}

func emailFromJWT(token string) string {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	return strings.TrimSpace(claims.Email)
}

func fetchChatAccountEmail(host, accessToken string) string {
	if host == "" || strings.TrimSpace(accessToken) == "" {
		return ""
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(host, "/")+"/api/v1/auths/", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: resolverTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	var info struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return ""
	}
	return strings.TrimSpace(info.Email)
}

func resolveFullAccountEmail(provider string, tokens *OAuthFlowTokens) string {
	if tokens == nil {
		return ""
	}
	for _, candidate := range []string{tokens.Email, emailFromJWT(tokens.AccessToken), emailFromJWT(tokens.JWT)} {
		if isFullEmail(candidate) {
			return strings.TrimSpace(candidate)
		}
	}
	if email := fetchChatAccountEmail(chatAccountHosts[provider], tokens.AccessToken); isFullEmail(email) {
		return email
	}
	return ""
}
