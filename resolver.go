package main

// KeyResolver — converts the OAuth poll tokens into the actual coding-plan
// credential (mirror of zcode-api src/auth/resolver.ts):
//
//	zai    → POST api.z.ai/api/auth/z/login {token} → biz token →
//	         getCustomerInfo → ensure "zcode-api-key" → copy key (secret REQUIRED)
//	zai_cn → LINKED BigModel token (poll data.bigmodel.access_token) against
//	         bigmodel.cn with the RAW token as Authorization (no Bearer) →
//	         same org/project/api-key chain (secret optional) → stores the
//	         raw token as oauth_access_token for the project-JWT signing form.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	zaiAPIKeyTagName  = "zcode-api-key"
	defaultOrgMarker  = "默认机构"
	defaultProjMarker = "默认项目"
	resolverTimeout   = 20 * time.Second
)

var (
	zaiBizHost      = "https://api.z.ai"
	bigmodelBizHost = "https://bigmodel.cn"
)

type bizEnvelope struct {
	Code   json.Number     `json:"code"`
	Status json.Number     `json:"status"`
	Msg    string          `json:"msg"`
	Data   json.RawMessage `json:"data"`
}

// requestBizApi mirrors resolver.ts requestBizApi: Authorization header +
// JSON content type; success when code is absent or 0/200 ("0"/"200").
func requestBizApi(url, authorization string, method string, body []byte) (json.RawMessage, error) {
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequest(method, url, strings.NewReader(string(body)))
	} else {
		req, err = http.NewRequest(method, url, nil)
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: resolverTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("biz api %s failed: %w", url, err)
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 4<<20)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(truncate(string(raw), 200))
		if snippet != "" {
			return nil, fmt.Errorf("biz api %s failed: HTTP %d: %s", url, resp.StatusCode, snippet)
		}
		return nil, fmt.Errorf("biz api %s failed: HTTP %d", url, resp.StatusCode)
	}
	var env bizEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("biz api %s returned invalid JSON", url)
	}
	code := ""
	if env.Code != "" {
		code = env.Code.String()
	} else if env.Status != "" {
		code = env.Status.String()
	}
	if code != "" && code != "0" && code != "200" {
		msg := env.Msg
		if msg == "" {
			msg = "biz api error " + code
		}
		return nil, fmt.Errorf("%s", msg)
	}
	if len(env.Data) > 0 {
		return env.Data, nil
	}
	return raw, nil
}

// resolveZaiBizToken exchanges the OAuth token for a z.ai biz token.
func resolveZaiBizToken(accessToken string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, zaiBizHost+"/api/auth/z/login",
		strings.NewReader(string(mustJSON(map[string]string{"token": accessToken}))))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: resolverTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("z/login failed: %w", err)
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("z/login failed: HTTP %d", resp.StatusCode)
	}
	var body struct {
		AccessToken  string `json:"access_token"`
		AccessToken2 string `json:"accessToken"`
		Data         struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return "", fmt.Errorf("z/login returned invalid JSON")
	}
	token := body.AccessToken
	if token == "" {
		token = body.AccessToken2
	}
	if token == "" {
		token = body.Data.AccessToken
	}
	if token == "" {
		return "", fmt.Errorf("z/login returned unexpected shape: access_token missing or empty")
	}
	return token, nil
}

type customerOrgProject struct {
	OrgID  string
	ProjID string
}

type orgRecord struct {
	OrganizationID   string       `json:"organizationId"`
	OrganizationName string       `json:"organizationName"`
	Name             string       `json:"name"`
	ID               string       `json:"id"`
	OrgIDField       string       `json:"orgId"`
	Projects         []projRecord `json:"projects"`
}

type projRecord struct {
	ProjectID   string `json:"projectId"`
	ProjectName string `json:"projectName"`
	Name        string `json:"name"`
	ID          string `json:"id"`
	ProjectType any    `json:"projectType"`
}

// resolveCustomerInfo picks the default org/project (默认机构 / 默认项目 preferred,
// else first). projectType "2" entries are excluded (mintProjectJwt semantics).
func resolveCustomerInfo(host, authorization string) (*customerOrgProject, error) {
	data, err := requestBizApi(host+"/api/biz/customer/getCustomerInfo", authorization, http.MethodGet, nil)
	if err != nil {
		return nil, err
	}
	var info struct {
		Organizations []orgRecord `json:"organizations"`
		Orgs          []orgRecord `json:"orgs"`
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("getCustomerInfo returned invalid JSON")
	}
	orgs := info.Organizations
	if len(orgs) == 0 {
		orgs = info.Orgs
	}
	if len(orgs) == 0 {
		return nil, fmt.Errorf("no organizations found")
	}
	var org *orgRecord
	for i := range orgs {
		name := orgs[i].OrganizationName
		if name == "" {
			name = orgs[i].Name
		}
		if strings.Contains(name, defaultOrgMarker) {
			org = &orgs[i]
			break
		}
	}
	if org == nil {
		org = &orgs[0]
	}
	orgID := org.OrganizationID
	if orgID == "" {
		orgID = org.ID
	}
	if orgID == "" {
		orgID = org.OrgIDField
	}
	if orgID == "" || len(org.Projects) == 0 {
		return nil, fmt.Errorf("no projects found in default organization")
	}
	var project *projRecord
	for i := range org.Projects {
		p := &org.Projects[i]
		if projectTypeCode(p.ProjectType) == "2" {
			continue
		}
		name := p.ProjectName
		if name == "" {
			name = p.Name
		}
		if strings.Contains(name, defaultProjMarker) {
			project = p
			break
		}
		if project == nil {
			project = p
		}
	}
	if project == nil {
		return nil, fmt.Errorf("no usable projects in default organization")
	}
	projID := project.ProjectID
	if projID == "" {
		projID = project.ID
	}
	if projID == "" {
		return nil, fmt.Errorf("default project carries no project id")
	}
	return &customerOrgProject{OrgID: orgID, ProjID: projID}, nil
}

func projectTypeCode(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%v", t)
	default:
		return ""
	}
}

// findOrCreateApiKey lists org/project keys, reusing "zcode-api-key" when
// present, otherwise creating it.
func findOrCreateApiKey(host, authorization, orgID, projID string) (string, error) {
	listURL := fmt.Sprintf("%s/api/biz/v1/organization/%s/projects/%s/api_keys", host, orgID, projID)

	var existing []struct {
		Name     string `json:"name"`
		APIKey   string `json:"apiKey"`
		APIKeyLC string `json:"api_key"`
	}
	if data, err := requestBizApi(listURL, authorization, http.MethodGet, nil); err == nil {
		_ = json.Unmarshal(data, &existing)
	}
	for _, k := range existing {
		if k.Name == zaiAPIKeyTagName {
			if k.APIKey != "" {
				return k.APIKey, nil
			}
			if k.APIKeyLC != "" {
				return k.APIKeyLC, nil
			}
		}
	}

	data, err := requestBizApi(listURL, authorization, http.MethodPost, mustJSON(map[string]string{"name": zaiAPIKeyTagName}))
	if err != nil {
		return "", err
	}
	var created struct {
		APIKey   string `json:"apiKey"`
		APIKeyLC string `json:"api_key"`
	}
	_ = json.Unmarshal(data, &created)
	key := created.APIKey
	if key == "" {
		key = created.APIKeyLC
	}
	if key == "" {
		return "", fmt.Errorf("api key creation returned unexpected shape: apiKey missing or empty")
	}
	return key, nil
}

// getSecretKey copies the key (read-only secret view) — empty when refused.
func getSecretKey(host, authorization, orgID, projID, apiKey string) (string, error) {
	url := fmt.Sprintf("%s/api/biz/v1/organization/%s/projects/%s/api_keys/copy/%s", host, orgID, projID, apiKey)
	data, err := requestBizApi(url, authorization, http.MethodGet, nil)
	if err != nil {
		return "", err
	}
	var copy struct {
		SecretKey  string `json:"secretKey"`
		SecretKey2 string `json:"secret_key"`
	}
	_ = json.Unmarshal(data, &copy)
	if copy.SecretKey != "" {
		return copy.SecretKey, nil
	}
	return copy.SecretKey2, nil
}

// fetchAccountEmail best-effort resolves the account email from
// getCustomerInfo (data.email — server-masked like "du****st@gmail.com",
// enough to tell 20 accounts apart). Empty string when unavailable.
func fetchAccountEmail(host, authorization string) string {
	data, err := requestBizApi(host+"/api/biz/customer/getCustomerInfo", authorization, http.MethodGet, nil)
	if err != nil {
		return ""
	}
	var info struct {
		Email          string `json:"email"`
		CustomerName   string `json:"customerName"`
		NickName       string `json:"nickName"`
		CustomerNumber string `json:"customerNumber"`
		ID             any    `json:"id"`
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return ""
	}
	for _, candidate := range []string{info.Email, info.NickName, info.CustomerName} {
		if strings.TrimSpace(candidate) != "" {
			return strings.TrimSpace(candidate)
		}
	}
	if info.CustomerNumber != "" {
		return info.CustomerNumber
	}
	if idStr := fmt.Sprintf("%v", info.ID); idStr != "" && idStr != "<nil>" {
		return idStr
	}
	return ""
}

// sanitizeFileNameToken keeps filesystem-safe characters (the server-masked
// email carries asterisks that glob expansion would choke on).
func sanitizeFileNameToken(v string) string {
	var out []rune
	for _, r := range strings.TrimSpace(v) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_', r == '@':
			out = append(out, r)
		default:
			out = append(out, '_')
		}
	}
	token := string(out)
	if token == "" {
		return ""
	}
	return token
}

// resolveCodingPlanCredential mirrors resolver.ts resolveCodingPlanCredential.
func resolveCodingPlanCredential(accessToken, provider, userID string, linkedBigModel *struct {
	CustomerID  string
	AccessToken string
}) (*Credential, error) {
	if provider == identifierZai {
		bizToken, err := resolveZaiBizToken(accessToken)
		if err != nil {
			return nil, err
		}
		authorization := "Bearer " + bizToken
		op, err := resolveCustomerInfo(zaiBizHost, authorization)
		if err != nil {
			return nil, err
		}
		apiKey, err := findOrCreateApiKey(zaiBizHost, authorization, op.OrgID, op.ProjID)
		if err != nil {
			return nil, err
		}
		// api_keys/copy is deprecated/restricted on Z.AI (returns HTTP 403 on
		// OAuth biz tokens since the Project Access Token migration). Treat
		// secret retrieval as best-effort, persist the biz token for PAT
		// minting on coding-plan, and let start-plan run with the poll JWT.
		secret, err := getSecretKey(zaiBizHost, authorization, op.OrgID, op.ProjID, apiKey)
		if err != nil {
			hostLog("warn", "zcode plugin: zai api_keys/copy failed, continuing without static secret: "+err.Error(), map[string]any{"provider": provider})
			secret = ""
		}
		email := fetchAccountEmail(zaiBizHost, authorization)
		return &Credential{
			Type:             identifierZai,
			APIKey:           apiKey,
			Secret:           secret,
			OAuthAccessToken: bizToken,
			UserID:           userID,
			JWT:              "",
			Email:            orDefault(email, userID),
			Label:            "Z.AI Coding Plan",
		}, nil
	}

	// zai_cn walks the bigmodel chain with the LINKED BigModel token.
	rawToken := ""
	if linkedBigModel != nil {
		rawToken = linkedBigModel.AccessToken
	}
	if provider == identifierZaiCn && rawToken == "" {
		return nil, fmt.Errorf("zai_cn login: no linked BigModel credential in the poll response (data.bigmodel missing) — this CN account is not linked to a BigModel account; use the zai login instead")
	}
	host := bigmodelBizHost
	authorization := rawToken // bare — bigmodel rejects "Bearer"

	op, err := resolveCustomerInfo(host, authorization)
	if err != nil {
		return nil, err
	}
	apiKey, err := findOrCreateApiKey(host, authorization, op.OrgID, op.ProjID)
	if err != nil {
		return nil, err
	}
	fullKey := apiKey
	if secret, err := getSecretKey(host, authorization, op.OrgID, op.ProjID, apiKey); err == nil && secret != "" {
		fullKey = apiKey + "." + secret
	}
	email := fetchAccountEmail(host, rawToken)
	cred := &Credential{
		Type:             identifierZaiCn,
		APIKey:           fullKey,
		OAuthAccessToken: rawToken,
		CustomerID:       "",
		UserID:           userID,
		Email:            orDefault(email, userID),
		Label:            "BigModel Coding Plan",
	}
	if linkedBigModel != nil {
		cred.CustomerID = linkedBigModel.CustomerID
	}
	return cred, nil
}
