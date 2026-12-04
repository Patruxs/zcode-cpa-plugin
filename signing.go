package main

// Client Request Signing V4 — Go port of zcode-api src/proxy/client-signing.ts
// (mirror of the ZCode desktop `ClientRequestSigningV4Signer`).
//
// All message templates join their fields with literal NEWLINES (verified
// byte-exact upstream; space-joined is rejected by the gateway):
//
//	handshake HMAC    "get_sign_key\n{apiKeyId}\n{ts}\n{nonce}"
//	business Ed25519  "{apiKeyId}\n{ts}\n{clientVersion}\n{sessionId}\n{nonce}"
//	PoW challenge     sha256("{apiKeyId}\n{appId}\n{sessionId}\n{ts}") hex[:32]
//	PoW answer        sha256("{challenge}\n{answer}") → 8 leading zero bits
//
// Signatures are base64, never hex. Fail-open semantics match the client:
// handshake failure → unsigned; two consecutive 401 VERIFY_* rejections →
// permanent bypass for the (origin, credential) pair.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	handshakePath        = "/api/paas/c1f3a7e2/v2/client"
	signingAppID         = "zcode"
	powBits              = 8
	nonceBytes           = 16
	powNonceBytes        = 12
	kdfSalt              = "WD_CLIENT_SIGN_KDF_SALT"
	kdfInfoHMAC          = "getSignKey_hmac"
	kdfInfoEd25519       = "ed25519_priv"
	handshakeMethod      = "get_sign_key"
	handshakeTimeout     = 10 * time.Second
	mintFailureCooldown  = 60 * time.Second
	verifySignatureInval = "VERIFY_SIGNATURE_INVALID"
	verifyAPIKeyExpired  = "VERIFY_APIKEY_EXPIRED"
)

// hkdfSHA256 — RFC 5869 extract+expand (1 block, 256 bits is all we need).
func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	extractor := hmac.New(sha256.New, salt)
	extractor.Write(secret)
	prk := extractor.Sum(nil)
	out := make([]byte, 0, length)
	var t []byte
	counter := byte(1)
	for len(out) < length {
		mac := hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:length]
}

// parsedSigningCredential is the dual-form credential parse (3.15.1 `FSr`).
type parsedSigningCredential struct {
	APIKeyID       string
	Secret         string
	HandshakeField string // "apiKey" | "accessToken"
}

// parseSigningCredentialForm: a 3-segment JWT with header alg=HS256 +
// sign_type=SIGN and payload token_use=project_access is the accessToken form
// (secret = whole JWT, apiKeyId from the api_key claim); anything else splits
// at the single dot.
func parseSigningCredentialForm(credential string) *parsedSigningCredential {
	segments := strings.Split(credential, ".")
	if len(segments) == 3 && segments[2] != "" {
		header, hErr := decodeJWTPart(segments[0])
		payload, pErr := decodeJWTPart(segments[1])
		if hErr == nil && pErr == nil {
			alg, _ := header["alg"].(string)
			signType, _ := header["sign_type"].(string)
			tokenUse, _ := payload["token_use"].(string)
			apiKey, _ := payload["api_key"].(string)
			if alg == "HS256" && signType == "SIGN" && tokenUse == "project_access" && strings.TrimSpace(apiKey) != "" {
				return &parsedSigningCredential{APIKeyID: apiKey, Secret: credential, HandshakeField: "accessToken"}
			}
		}
		return nil
	}
	dot := strings.Index(credential, ".")
	if dot <= 0 || dot != strings.LastIndex(credential, ".") {
		return nil
	}
	id := credential[:dot]
	secret := credential[dot+1:]
	if strings.TrimSpace(id) == "" || strings.TrimSpace(secret) == "" {
		return nil
	}
	return &parsedSigningCredential{APIKeyID: id, Secret: secret, HandshakeField: "apiKey"}
}

func decodeJWTPart(part string) (map[string]any, error) {
	std := strings.NewReplacer("-", "+", "_", "/").Replace(part)
	if pad := len(std) % 4; pad != 0 {
		std += strings.Repeat("=", 4-pad)
	}
	raw, err := base64.StdEncoding.DecodeString(std)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func handshakeSignature(secret, message string) string {
	key := hkdfSHA256([]byte(secret), []byte(kdfSalt), []byte(kdfInfoHMAC), 32)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// decryptSigningPrivateKey: privateCipher = base64(iv[12] ‖ AES-GCM(ciphertext)),
// AES key = HKDF(secret, info="ed25519_priv"), AAD = apiKeyId, tag 128.
// Plaintext is the base64 PKCS#8 DER text of an Ed25519 private key.
func decryptSigningPrivateKey(apiKeyID, secret, privateCipher string) (ed25519.PrivateKey, error) {
	cipherBlob, err := base64.StdEncoding.DecodeString(privateCipher)
	if err != nil {
		return nil, fmt.Errorf("privateCipher invalid base64")
	}
	if len(cipherBlob) <= 12+16 {
		return nil, fmt.Errorf("privateCipher is too short")
	}
	aesKey := hkdfSHA256([]byte(secret), []byte(kdfSalt), []byte(kdfInfoEd25519), 32)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, cipherBlob[:12], cipherBlob[12:], []byte(apiKeyID))
	if err != nil {
		return nil, fmt.Errorf("privateCipher decrypt failed: %w", err)
	}
	pkcs8, err := base64.StdEncoding.DecodeString(string(plain))
	if err != nil {
		return nil, fmt.Errorf("plaintext is not base64 pkcs8: %w", err)
	}
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("pkcs8 parse failed: %w", err)
	}
	edKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not Ed25519")
	}
	return edKey, nil
}

func hasLeadingZeroBits(digest []byte, bits int) bool {
	fullBytes := bits / 8
	for i := 0; i < fullBytes; i++ {
		if digest[i] != 0 {
			return false
		}
	}
	remainder := bits % 8
	if remainder == 0 {
		return true
	}
	mask := byte((255 << (8 - remainder)) & 255)
	if fullBytes >= len(digest) {
		return false
	}
	return digest[fullBytes]&mask == 0
}

// createProofOfWork returns "{nonce24hex}{counter8hex}" whose
// sha256("{seed}\n{candidate}") digest has 8 leading zero bits.
func createProofOfWork(apiKeyID, sessionID, ts string) string {
	seedDigest := sha256.Sum256([]byte(apiKeyID + "\n" + signingAppID + "\n" + sessionID + "\n" + ts))
	seed := hex.EncodeToString(seedDigest[:])[:32]
	nonce := randomHex(powNonceBytes)
	for counter := uint64(0); counter <= 0xFFFFFFFF; counter++ {
		candidate := fmt.Sprintf("%s%08x", nonce, counter)
		digest := sha256.Sum256([]byte(seed + "\n" + candidate))
		if hasLeadingZeroBits(digest[:], powBits) {
			return candidate
		}
	}
	return ""
}

// signingHeaderNames are stripped before re-appending fresh signed headers.
var signingHeaderNames = map[string]struct{}{
	"x-client-ts":      {},
	"x-client-version": {},
	"x-client-sig":     {},
	"x-client-nonce":   {},
	"x-app-id":         {},
	"x-client-pow":     {},
}

// signingManager caches handshake keys per (origin ‖ credential), with the
// VERIFY rejection ladder and the zai_cn project-JWT mint.
type signingManager struct {
	mu        sync.Mutex
	enabled   bool
	appVer    string
	states    map[string]*signerState
	projJWT   *projectJWT
	mintNegAt time.Time
	onceNote  map[string]struct{}
}

type signerState struct {
	privKey ed25519.PrivateKey
	bypass  bool
}

type projectJWT struct {
	credentialKey string
	jwt           string
	expMs         int64
}

func newSigningManager(enabled bool, appVersion string) *signingManager {
	return &signingManager{
		enabled:  enabled,
		appVer:   appVersion,
		states:   map[string]*signerState{},
		onceNote: map[string]struct{}{},
	}
}

func (s *signingManager) setEnabled(enabled bool) {
	s.mu.Lock()
	s.enabled = enabled
	s.mu.Unlock()
}

func (s *signingManager) noteOnce(key, msg string) {
	s.mu.Lock()
	if _, seen := s.onceNote[key]; seen {
		s.mu.Unlock()
		return
	}
	s.onceNote[key] = struct{}{}
	s.mu.Unlock()
	hostLog("info", "client-signing: "+msg, nil)
}

func (s *signingManager) stateKey(origin, credential string) string {
	return origin + "\n" + credential
}

func (s *signingManager) invalidateState(key string) {
	if st, ok := s.states[key]; ok {
		st.privKey = nil
	}
}

func (s *signingManager) setBypass(key string) {
	st, ok := s.states[key]
	if !ok {
		st = &signerState{}
		s.states[key] = st
	}
	st.bypass = true
	s.noteOnce("bypass:"+key, "VERIFY rejection persisted — bypassing signing for this credential")
}

// resolveParsedCredential returns the credential form to sign with. Bigmodel
// family (incl. zai_cn) always mints a project_access JWT from the raw OAuth
// token; zai mints a project_access JWT from the stored biz token when no
// static secret was obtained (e.g. api_keys/copy returned 403).
func (s *signingManager) resolveParsedCredential(cred *Credential) *parsedSigningCredential {
	direct := parseSigningCredentialForm(cred.credentialString())
	if direct != nil && direct.HandshakeField == "accessToken" {
		return direct
	}
	family := providerFamily(cred.Type)
	needPAT := cred.OAuthAccessToken != "" && (family == "bigmodel" || (family == "zai" && cred.Secret == ""))
	if !needPAT {
		return direct
	}
	now := time.Now()
	s.mu.Lock()
	cachedJWT := s.projJWT
	negAt := s.mintNegAt
	s.mu.Unlock()
	if cachedJWT != nil && cachedJWT.credentialKey == cred.credentialString() && cachedJWT.expMs-5_000 > now.UnixMilli() {
		if cached := parseSigningCredentialForm(cachedJWT.jwt); cached != nil {
			return cached
		}
		s.mu.Lock()
		s.projJWT = nil
		s.mu.Unlock()
	}
	if now.Before(negAt) {
		return direct
	}
	minted := s.mintProjectJWT(family, cred.OAuthAccessToken, directAPIKeyID(cred))
	if minted == nil {
		s.mu.Lock()
		s.mintNegAt = now.Add(mintFailureCooldown)
		s.mu.Unlock()
		return direct
	}
	parsed := parseSigningCredentialForm(minted.jwt)
	if parsed == nil {
		s.mu.Lock()
		s.mintNegAt = now.Add(mintFailureCooldown)
		s.mu.Unlock()
		s.noteOnce("pt-parse", "minted project token failed strict parse — falling back to apiKey form")
		return direct
	}
	minted.credentialKey = cred.credentialString()
	s.mu.Lock()
	s.projJWT = minted
	// The private key is keyed to the previous secret — force a re-handshake.
	s.invalidateAllStates()
	s.mu.Unlock()
	return parsed
}

// codingPlanAuthToken returns the wire credential for coding-plan requests:
// when a zai credential has no static secret (api_keys/copy unavailable) but
// carries a biz token, it resolves/mints a short-lived PAT.
func (s *signingManager) codingPlanAuthToken(cred *Credential) string {
	if s != nil && cred != nil && providerFamily(cred.Type) == "zai" && cred.Secret == "" && cred.OAuthAccessToken != "" {
		if parsed := s.resolveParsedCredential(cred); parsed != nil && parsed.HandshakeField == "accessToken" {
			return parsed.Secret
		}
	}
	return cred.credentialString()
}

// invalidateAllStates drops every cached private key (project JWT rotated).
func (s *signingManager) invalidateAllStates() {
	for _, st := range s.states {
		st.privKey = nil
	}
}

func directAPIKeyID(cred *Credential) string {
	parsed := parseSigningCredentialForm(cred.credentialString())
	if parsed != nil {
		return parsed.APIKeyID
	}
	return strings.SplitN(cred.APIKey, ".", 2)[0]
}

// mintProjectJWT mirrors the 3.15.1+ ProjectAccessTokenClient for both
// bigmodel (bigmodel.cn) and zai (api.z.ai).
func (s *signingManager) mintProjectJWT(family, oauthAccessToken, apiKeyID string) *projectJWT {
	if apiKeyID == "" {
		s.noteOnce("pt-key", "project token mint skipped: credential has no apiKeyId segment")
		return nil
	}
	bare := strings.TrimPrefix(oauthAccessToken, "Bearer ")
	host := bigmodelBizHost
	infoAuth := bare
	if family == "zai" {
		host = zaiBizHost
		infoAuth = "Bearer " + bare
	}
	client := &http.Client{Timeout: 15 * time.Second}

	req, err := http.NewRequest(http.MethodGet, host+"/api/biz/customer/getCustomerInfo", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", infoAuth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		s.noteOnce("pt-network", "project token mint failed (network/timeout)")
		return nil
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 2<<20)
	var info struct {
		Data struct {
			Organizations []orgRecord `json:"organizations"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		s.noteOnce("pt-network", "project token mint failed (invalid getCustomerInfo)")
		return nil
	}
	var org *orgRecord
	var project *projRecord
	for i := range info.Data.Organizations {
		o := &info.Data.Organizations[i]
		filtered := make([]projRecord, 0, len(o.Projects))
		for _, p := range o.Projects {
			if strings.TrimSpace(projectTypeCode(p.ProjectType)) != "2" {
				filtered = append(filtered, p)
			}
		}
		if len(filtered) == 0 || o.OrganizationID == "" {
			continue
		}
		o.Projects = filtered
		name := o.OrganizationName
		if name == "" {
			name = o.Name
		}
		if org == nil || strings.Contains(name, defaultOrgMarker) {
			org = o
			if strings.Contains(name, defaultOrgMarker) {
				break
			}
		}
	}
	if org != nil {
		for i := range org.Projects {
			p := &org.Projects[i]
			name := p.ProjectName
			if name == "" {
				name = p.Name
			}
			if project == nil || strings.Contains(name, defaultProjMarker) {
				project = p
				if strings.Contains(name, defaultProjMarker) {
					break
				}
			}
		}
	}
	if org == nil || project == nil || project.ProjectID == "" {
		s.noteOnce("pt-project", "project token mint failed: no usable org/project in getCustomerInfo (re-login may help)")
		return nil
	}

	ptURL := fmt.Sprintf("%s/api/biz/v1/organization/%s/projects/%s/api_keys/%s/access_tokens",
		host, org.OrganizationID, project.ProjectID, apiKeyID)
	body := mustJSON(map[string]string{"clientType": "zcode", "clientVersion": s.appVer})
	req2, err := http.NewRequest(http.MethodPost, ptURL, strings.NewReader(string(body)))
	if err != nil {
		return nil
	}
	req2.Header.Set("Authorization", "Bearer "+bare)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil {
		s.noteOnce("pt-network", "project token mint failed (network/timeout)")
		return nil
	}
	defer resp2.Body.Close()
	raw2 := readAllLimited(resp2.Body, 64<<10)
	var pt struct {
		Code int `json:"code"`
		Data struct {
			AccessToken string `json:"accessToken"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw2, &pt); err != nil {
		return nil
	}
	if pt.Code != 200 || pt.Data.AccessToken == "" {
		s.noteOnce("pt-mint", fmt.Sprintf("project token mint rejected (code=%d)", pt.Code))
		return nil
	}
	expMs := time.Now().Add(60 * time.Minute).UnixMilli()
	if payload, err := decodeJWTPart(strings.Split(pt.Data.AccessToken, ".")[1]); err == nil {
		if exp, ok := payload["exp"].(float64); ok && exp > 0 {
			expMs = int64(exp) * 1000
		}
	}
	s.noteOnce("pt-ok", "project access token minted — signing with the accessToken (JWT) form")
	return &projectJWT{jwt: pt.Data.AccessToken, expMs: expMs}
}

// ensurePrivateKey performs (and caches) the handshake for (origin, cred).
func (s *signingManager) ensurePrivateKey(origin string, parsed *parsedSigningCredential) (ed25519.PrivateKey, error) {
	key := s.stateKey(origin, parsed.APIKeyID+"."+parsed.HandshakeField)
	s.mu.Lock()
	st, ok := s.states[key]
	if !ok {
		st = &signerState{}
		s.states[key] = st
	}
	if st.bypass {
		s.mu.Unlock()
		return nil, fmt.Errorf("signing bypassed")
	}
	if st.privKey != nil {
		priv := st.privKey
		s.mu.Unlock()
		return priv, nil
	}
	s.mu.Unlock()

	priv, err := s.performHandshake(parsed, origin)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	st.privKey = priv
	s.mu.Unlock()
	return priv, nil
}

func (s *signingManager) performHandshake(parsed *parsedSigningCredential, origin string) (ed25519.PrivateKey, error) {
	ts := fmt.Sprintf("%d", time.Now().UnixMilli())
	nonce := randomHex(nonceBytes)
	sig := handshakeSignature(parsed.Secret, handshakeMethod+"\n"+parsed.APIKeyID+"\n"+ts+"\n"+nonce)

	authValue := parsed.APIKeyID + "." + parsed.Secret
	authHeader := authValue
	bodyKey := "apiKey"
	if parsed.HandshakeField == "accessToken" {
		authHeader = "Bearer " + parsed.Secret
		authValue = parsed.Secret
		bodyKey = "accessToken"
	}

	payload := map[string]string{
		bodyKey: authValue,
		"nonce": nonce,
		"sig":   sig,
		"ts":    ts,
	}
	req, err := http.NewRequest(http.MethodPost, origin+handshakePath, strings.NewReader(string(mustJSON(payload))))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: handshakeTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("handshake failed: %w", err)
	}
	defer resp.Body.Close()
	raw := readAllLimited(resp.Body, 1<<20)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("handshake_http_%d", resp.StatusCode)
	}
	var env struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			PrivateCipher string `json:"privateCipher"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("handshake returned invalid JSON")
	}
	if env.Code == 500 {
		return nil, fmt.Errorf("handshake_server_500")
	}
	if env.Code != 200 {
		return nil, fmt.Errorf("handshake_rejected: %s", env.Msg)
	}
	if env.Data.PrivateCipher == "" {
		return nil, fmt.Errorf("handshake_omitted_privateCipher")
	}
	return decryptSigningPrivateKey(parsed.APIKeyID, parsed.Secret, env.Data.PrivateCipher)
}

// signRequest returns the full ordered header set with signing pairs appended
// (X-Client-Ts, X-Client-Version, X-Client-Sig, X-Session-Id, X-Client-Nonce,
// X-App-Id, X-Client-Pow). Signed=false sends the unsigned pairs as-is.
func (s *signingManager) signRequest(cred *Credential, origin string, pairs [][2]string, sessionID string) ([][2]string, bool) {
	if !s.enabled {
		return pairs, false
	}
	plan := cred.planType(rt.config().Plan)
	if plan == "start-plan" {
		return pairs, false
	}
	if strings.TrimSpace(sessionID) == "" {
		s.noteOnce("no-session", "upstream request has no x-session-id — signing skipped")
		return pairs, false
	}
	parsed := s.resolveParsedCredential(cred)
	if parsed == nil {
		// Legacy key without the {id}.{secret} separator — fail-open unsigned.
		return pairs, false
	}
	key := s.stateKey(origin, parsed.APIKeyID+"."+parsed.HandshakeField)
	s.mu.Lock()
	bypass := false
	if st, ok := s.states[key]; ok {
		bypass = st.bypass
	}
	s.mu.Unlock()
	if bypass {
		return pairs, false
	}

	priv, err := s.ensurePrivateKey(origin, parsed)
	if err != nil {
		s.invalidateState(key)
		s.noteOnce("hs:"+key, "signing handshake failed — sending unsigned ("+err.Error()+")")
		return pairs, false
	}

	ts := fmt.Sprintf("%d", time.Now().UnixMilli())
	nonce := randomHex(nonceBytes)
	pow := createProofOfWork(parsed.APIKeyID, sessionID, ts)
	if pow == "" {
		s.noteOnce("pow", "proof of work failed — sending unsigned")
		return pairs, false
	}
	message := parsed.APIKeyID + "\n" + ts + "\n" + s.appVer + "\n" + sessionID + "\n" + nonce
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(message)))

	cleaned := make([][2]string, 0, len(pairs)+7)
	for _, pair := range pairs {
		lower := strings.ToLower(pair[0])
		if _, skip := signingHeaderNames[lower]; skip || lower == "x-session-id" {
			continue
		}
		cleaned = append(cleaned, pair)
	}
	cleaned = append(cleaned,
		[2]string{"X-Client-Ts", ts},
		[2]string{"X-Client-Version", s.appVer},
		[2]string{"X-Client-Sig", sig},
		[2]string{"X-Session-Id", sessionID},
		[2]string{"X-Client-Nonce", nonce},
		[2]string{"X-App-Id", signingAppID},
		[2]string{"X-Client-Pow", pow},
	)
	return cleaned, true
}

// isVerifyFailure mirrors isVerifyFailure: HTTP 401 envelope mentioning the
// VERIFY_* reasons anywhere in msg/reason/error fields.
func isVerifyFailure(status int, body []byte) bool {
	if status != http.StatusUnauthorized {
		return false
	}
	probe := strings.ToLower(string(body))
	return strings.Contains(probe, strings.ToLower(verifySignatureInval)) ||
		strings.Contains(probe, strings.ToLower(verifyAPIKeyExpired))
}

// sendWithClientSigning runs the full retry ladder:
// signed → 401 VERIFY: re-handshake + re-sign → second 401 VERIFY: bypass.
func (s *signingManager) sendWithClientSigning(cred *Credential, url string, basePairs func() [][2]string, sessionID string, send func(pairs [][2]string) (*upstreamResponse, *execError)) (*upstreamResponse, *execError) {
	if s == nil || !s.enabled || cred.planType(rt.config().Plan) == "start-plan" {
		return send(basePairs())
	}
	origin := originOf(url)
	firstPairs, signed := s.signRequest(cred, origin, basePairs(), sessionID)
	resp, err := send(firstPairs)
	if err != nil || !signed || resp == nil || !isVerifyFailure(resp.StatusCode, resp.Body) {
		return resp, err
	}
	hostLog("info", "client-signing: 401 VERIFY_SIGNATURE_* — invalidating signing key and retrying once", nil)
	key := s.stateKey(origin, credentialStateKey(cred))
	s.invalidateState(key)
	secondPairs, signed2 := s.signRequest(cred, origin, basePairs(), sessionID)
	resp2, err2 := send(secondPairs)
	if err2 != nil || !signed2 || resp2 == nil || !isVerifyFailure(resp2.StatusCode, resp2.Body) {
		return resp2, err2
	}
	s.setBypass(key)
	hostLog("info", "client-signing: 401 VERIFY_SIGNATURE_* twice — sending unsigned (signing bypassed)", nil)
	return send(basePairs())
}

func credentialStateKey(cred *Credential) string {
	parsed := parseSigningCredentialForm(cred.credentialString())
	if parsed != nil {
		return parsed.APIKeyID + "." + parsed.HandshakeField
	}
	return cred.credentialString()
}

func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return rawURL
	}
	return u.Scheme + "://" + u.Host
}
