package main

// ProviderExecutor — anthropic-plane execution against the Z.AI / BigModel
// upstream. Input format is always "anthropic" (the host translates
// OpenAI/Responses/Gemini clients into Claude messages before calling us),
// matching zcode-api's design where both plans post anthropic upstream.
//
// Errors flow back as the RPC error envelope with pluginabi routing codes;
// streaming flows asynchronously via host.stream.emit / host.stream.close.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// execError carries an upstream failure into the RPC error envelope with the
// routing metadata CPA's cooldown pipeline understands.
type execError struct {
	Code       string
	Message    string
	HTTPStatus int
	RetryAfter int
}

func (e *execError) Error() string { return e.Message }

// StatusCode lets the C-ABI dispatcher surface the HTTP status.
func (e *execError) StatusCode() int { return e.HTTPStatus }

func newExecError(status int, code, message string) *execError {
	return &execError{Code: code, Message: message, HTTPStatus: status}
}

// captchaHeadersForPlan returns the verify header pairs for plans that carry
// the Aliyun captcha gate (start-plan LLM plane). Captcha-disabled config →
// no headers; acquisition failure → error (a captcha-less start-plan send is
// answered upstream with a bare 502, mirroring zcode-api handler.ts).
func captchaHeadersForPlan(plan string, force bool) ([][2]string, *execError) {
	if plan != "start-plan" || !rt.config().Captcha.enabled() {
		return nil, nil
	}
	var (
		pairs [][2]string
		err   error
	)
	if force {
		pairs, err = captchaMgr.captchaHeaderPairs(context.Background(), captchaDefaultBudget)
	} else {
		pairs, err = captchaMgr.captchaHeaderPairsForChat(context.Background(), captchaDefaultBudget)
	}
	if err != nil {
		return nil, newExecError(http.StatusServiceUnavailable, "captcha_solver_failed",
			"start-plan requires an Aliyun captcha token and acquisition failed: "+err.Error())
	}
	return pairs, nil
}

// handleExecute processes a non-streaming completion.
func handleExecute(req pluginapi.ExecutorRequest) (pluginapi.ExecutorResponse, *execError) {
	cred, errExec := resolveExecutorCredential(req)
	if errExec != nil {
		return pluginapi.ExecutorResponse{}, errExec
	}
	plan := effectivePlan(cred)
	url := buildUpstreamURL(cred, plan)
	payload, sessionID := preparePayload(req, cred)

	for attempt := 0; ; attempt++ {
		captchaPairs, capErr := captchaHeadersForPlan(plan, attempt > 0)
		if capErr != nil {
			return pluginapi.ExecutorResponse{}, capErr
		}
		signer := rt.signerFor()
		resp, execErr := signer.sendWithClientSigning(cred, url, func() [][2]string {
			pairs := buildBaseHeaderPairs(cred, plan, sessionID, req.Headers)
			return append(pairs, captchaPairs...)
		}, sessionID, func(pairs [][2]string) (*upstreamResponse, *execError) {
			headers := headerMapFromPairs(pairs)
			r, err := hostDo(reqContext{}, pluginapi.HTTPRequest{Method: http.MethodPost, URL: url, Headers: headers, Body: payload})
			if err != nil {
				return nil, newExecError(http.StatusBadGateway, pluginabi.ErrorCodeTransientTransport, "zcode upstream transport failed: "+err.Error())
			}
			return &upstreamResponse{StatusCode: r.StatusCode, Headers: r.Headers, Body: r.Body}, nil
		})
		if execErr != nil {
			return pluginapi.ExecutorResponse{}, execErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			// Aliyun challenge → mint a fresh token and retry ONCE
			// (captcha-retry.ts semantics).
			if attempt == 0 && isCaptchaChallenge(resp.StatusCode, resp.Headers, resp.Body) {
				hostLog("info", "zcode: captcha challenge on start-plan response — retrying once with a fresh token", nil)
				continue
			}
			return pluginapi.ExecutorResponse{}, upstreamErrorResponse(resp, plan)
		}
		if biz, envErr := gatewayEnvelopeError(resp.Body); envErr != nil {
			if attempt == 0 && biz == 3007 {
				hostLog("info", "zcode: captcha challenge envelope on start-plan response — retrying once with a fresh token", nil)
				continue
			}
			return pluginapi.ExecutorResponse{}, envErr
		}
		return pluginapi.ExecutorResponse{
			Payload:     resp.Body,
			Headers:     http.Header(resp.Headers),
			Metadata:    map[string]any{"plan": plan, "provider": cred.Type},
			Attribution: executorAttribution(req, cred),
		}, nil
	}
}

// handleExecuteStream processes a streaming completion, emitting raw
// anthropic SSE frames over the host stream bridge (async mode).
func handleExecuteStream(req pluginapi.ExecutorRequest, streamID string) (pluginapi.ExecutorStreamResponse, *execError) {
	cred, errExec := resolveExecutorCredential(req)
	if errExec != nil {
		return pluginapi.ExecutorStreamResponse{}, errExec
	}
	plan := effectivePlan(cred)
	url := buildUpstreamURL(cred, plan)
	payload, sessionID := preparePayload(req, cred)

	for attempt := 0; ; attempt++ {
		captchaPairs, capErr := captchaHeadersForPlan(plan, attempt > 0)
		if capErr != nil {
			return pluginapi.ExecutorStreamResponse{}, capErr
		}
		signer := rt.signerFor()
		resp, execErr := signer.sendWithClientSigning(cred, url, func() [][2]string {
			pairs := buildBaseHeaderPairs(cred, plan, sessionID, req.Headers)
			return append(pairs, captchaPairs...)
		}, sessionID, func(pairs [][2]string) (*upstreamResponse, *execError) {
			headers := headerMapFromPairs(pairs)
			return sendUpstreamStream(http.MethodPost, url, headers, payload)
		})
		if execErr != nil {
			return pluginapi.ExecutorStreamResponse{}, execErr
		}
		if resp.stream == nil {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				// 2xx with a JSON body instead of SSE: the gateway's
				// business envelope (quota / captcha / empty reply).
				biz, envErr := gatewayEnvelopeError(resp.Body)
				if attempt == 0 && biz == 3007 {
					hostLog("info", "zcode: captcha challenge envelope on start-plan stream — retrying once with a fresh token", nil)
					continue
				}
				if envErr == nil {
					envErr = newExecError(http.StatusBadGateway, "upstream_error",
						"zcode upstream answered a stream request with a non-SSE body: "+truncate(string(resp.Body), 300))
				}
				return pluginapi.ExecutorStreamResponse{}, envErr
			}
			if attempt == 0 && isCaptchaChallenge(resp.StatusCode, resp.Headers, resp.Body) {
				hostLog("info", "zcode: captcha challenge on start-plan stream — retrying once with a fresh token", nil)
				continue
			}
			return pluginapi.ExecutorStreamResponse{}, upstreamErrorResponse(resp, plan)
		}
		// Pump upstream chunks → SSE frames → host.stream.emit.
		go pumpUpstreamStream(resp.stream, streamID)
		return pluginapi.ExecutorStreamResponse{
			Headers:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Attribution: executorAttribution(req, cred),
		}, nil
	}
}

// pumpUpstreamStream splits raw upstream bytes into complete SSE events and
// emits each frame to the host stream. Closes the executor stream at the end.
func pumpUpstreamStream(ch <-chan streamChunk, streamID string) {
	scanner := &sseScanner{}
	for chunk := range ch {
		if chunk.Err != nil {
			closeExecutorStream(streamID, &pluginabi.Error{
				Code:       pluginabi.ErrorCodeStreamTruncated,
				Message:    chunk.Err.Error(),
				HTTPStatus: http.StatusBadGateway,
			})
			return
		}
		for _, frame := range scanner.push(chunk.Payload) {
			if err := emitStreamChunk(streamID, frameWithTerminator(frame)); err != nil {
				closeExecutorStream(streamID, &pluginabi.Error{Code: "stream_emit_failed", Message: err.Error()})
				return
			}
		}
	}
	if len(scanner.buf) > 0 {
		_ = emitStreamChunk(streamID, frameWithTerminator(scanner.buf))
	}
	closeExecutorStream(streamID, nil)
}

func frameWithTerminator(frame []byte) []byte {
	out := make([]byte, 0, len(frame)+2)
	out = append(out, frame...)
	out = append(out, '\n', '\n')
	return out
}

// resolveExecutorCredential parses the StorageJSON credential.
func resolveExecutorCredential(req pluginapi.ExecutorRequest) (*Credential, *execError) {
	if len(req.StorageJSON) == 0 {
		return nil, newExecError(http.StatusUnauthorized, pluginabi.ErrorCodeRequestScoped, "zcode credential missing for this request")
	}
	cred, err := parseCredential(req.StorageJSON)
	if err != nil {
		return nil, newExecError(http.StatusUnauthorized, pluginabi.ErrorCodeRequestScoped, "zcode credential invalid: "+err.Error())
	}
	if cred.APIKey == "" && cred.JWT == "" {
		return nil, newExecError(http.StatusUnauthorized, pluginabi.ErrorCodeRequestScoped, "zcode credential carries neither api key nor jwt — re-login required")
	}
	return cred, nil
}

func effectivePlan(cred *Credential) string {
	return cred.planType(rt.config().Plan)
}

// preparePayload transforms the anthropic payload and derives the session id
// required by the signing plane.
func preparePayload(req pluginapi.ExecutorRequest, cred *Credential) ([]byte, string) {
	sessionID := detectInboundSession(req.Headers)
	if sessionID == "" {
		sessionID = sessionIDForDevice(rt.deviceID())
	} else {
		sessionID = stripHeaderInternalPrefixes(sessionID)
	}
	metadataUserID := buildAnthropicMetadataUserId(rt.deviceID(), sessionID)
	payload := transformAnthropicBody(req.Payload, effectivePlan(cred), metadataUserID)
	return payload, sessionID
}

type streamChunk struct {
	Payload []byte
	Err     error
}

// upstreamResponse is the shared upstream result. Non-streaming calls fill
// Body; streaming calls fill stream (nil when the status was an error).
type upstreamResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
	stream     <-chan streamChunk
}

// sendUpstreamStream opens host.http.do_stream. Error statuses are drained
// into Body so the VERIFY/captcha ladder can read them.
func sendUpstreamStream(method, url string, headers map[string][]string, body []byte) (*upstreamResponse, *execError) {
	conn, err := hostStream(pluginapi.HTTPRequest{Method: method, URL: url, Headers: headers, Body: body})
	if err != nil {
		return nil, newExecError(http.StatusBadGateway, pluginabi.ErrorCodeTransientTransport, "zcode upstream stream failed: "+err.Error())
	}
	// Error statuses, and 2xx answers carrying a JSON envelope instead of SSE,
	// are drained so the caller can classify them.
	isJSON := strings.Contains(strings.ToLower(firstHeader(conn.headers, "Content-Type")), "json")
	if conn.statusCode < 200 || conn.statusCode >= 300 || isJSON {
		var buf []byte
		for {
			chunk, ok := conn.Read()
			if !ok || chunk.Err != nil {
				break
			}
			buf = append(buf, chunk.Payload...)
			if len(buf) > 1<<20 {
				break
			}
		}
		conn.Close()
		return &upstreamResponse{StatusCode: conn.statusCode, Headers: conn.headers, Body: buf}, nil
	}
	ch := make(chan streamChunk)
	go func() {
		defer close(ch)
		defer conn.Close()
		for {
			chunk, ok := conn.Read()
			if !ok {
				return
			}
			ch <- streamChunk{Payload: chunk.Payload, Err: chunk.Err}
		}
	}()
	return &upstreamResponse{StatusCode: conn.statusCode, Headers: conn.headers, stream: ch}, nil
}

// upstreamErrorResponse converts a non-2xx upstream response into a routing
// plugin error, mapping the zcode envelope biz codes.
func upstreamErrorResponse(resp *upstreamResponse, plan string) *execError {
	body := resp.Body
	message := upstreamErrorMessage(resp.StatusCode, body)
	// start-plan captcha gate: surface an actionable message instead of a
	// bare 502 (the official client solves Aliyun captcha here; this plugin
	// does not embed a captcha solver).
	if plan == "start-plan" && (resp.StatusCode == http.StatusForbidden || strings.Contains(strings.ToLower(string(body)), "captcha")) {
		return newExecError(resp.StatusCode, pluginabi.ErrorCodeRequestScoped,
			"start-plan gateway requires an Aliyun captcha token for this request; the zcode plugin does not embed a captcha solver — use the coding-plan plane")
	}
	if biz, ok := extractBizCode(body); ok {
		switch biz {
		case 1005:
			return newExecError(http.StatusTooManyRequests, pluginabi.ErrorCodeCredentialQuota, message)
		case 3007:
			return newExecError(http.StatusForbidden, pluginabi.ErrorCodeRequestScoped, message)
		}
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return newExecError(http.StatusUnauthorized, pluginabi.ErrorCodeRequestScoped, message)
	case http.StatusForbidden:
		return newExecError(http.StatusForbidden, pluginabi.ErrorCodeRequestScoped, message)
	case http.StatusTooManyRequests:
		return newExecError(http.StatusTooManyRequests, pluginabi.ErrorCodeTransientRateLimit, message)
	case http.StatusNotFound:
		return newExecError(http.StatusNotFound, pluginabi.ErrorCodeModelNotFound, message)
	}
	return newExecError(resp.StatusCode, "upstream_error", message)
}

// upstreamErrorMessage extracts the friendliest message from an upstream error.
func upstreamErrorMessage(status int, body []byte) string {
	var env struct {
		Msg     string `json:"msg"`
		Message string `json:"message"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
		Data struct {
			Reason string `json:"reason"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err == nil {
		for _, m := range []string{env.Msg, env.Message, env.Error.Message, env.Data.Reason} {
			if strings.TrimSpace(m) != "" {
				return fmt.Sprintf("upstream %d: %s", status, m)
			}
		}
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed != "" {
		if len(trimmed) > 400 {
			trimmed = trimmed[:400] + "…"
		}
		return fmt.Sprintf("upstream %d: %s", status, trimmed)
	}
	return fmt.Sprintf("upstream %d", status)
}

// gatewayEnvelopeError classifies a 2xx body. The start-plan gateway answers some
// failures with HTTP 200 and its business envelope instead of an Anthropic
// message, e.g. {"code":1005,"msg":"exceed quota limit","logid":"..."} or the
// empty {"code":0,"msg":"","logid":"..."}. Returns (0, nil) for a normal
// Anthropic payload; otherwise the biz code and a routing error.
func gatewayEnvelopeError(body []byte) (int, *execError) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return 0, newExecError(http.StatusBadGateway, "upstream_error", "zcode upstream returned an empty body")
	}
	if trimmed[0] != '{' {
		return 0, nil
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		return 0, nil
	}
	if _, isAnthropic := env["type"]; isAnthropic {
		return 0, nil
	}
	_, hasCode := env["code"]
	_, hasMsg := env["msg"]
	_, hasLogID := env["logid"]
	if !hasCode || (!hasMsg && !hasLogID) {
		return 0, nil
	}
	biz, _ := extractBizCode([]byte(trimmed))
	var msg, logID string
	_ = json.Unmarshal(env["msg"], &msg)
	_ = json.Unmarshal(env["logid"], &logID)
	message := fmt.Sprintf("zcode upstream code=%d msg=%q logid=%s", biz, msg, logID)
	switch biz {
	case 1005:
		return biz, newExecError(http.StatusTooManyRequests, pluginabi.ErrorCodeCredentialQuota, message)
	case 3007:
		return biz, newExecError(http.StatusForbidden, pluginabi.ErrorCodeRequestScoped, message)
	case 0:
		return biz, newExecError(http.StatusBadGateway, "upstream_error", "zcode upstream returned an empty reply envelope: "+message)
	}
	return biz, newExecError(http.StatusBadGateway, "upstream_error", message)
}

func extractBizCode(body []byte) (int, bool) {
	var env struct {
		Code json.Number `json:"code"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Code == "" {
		return 0, false
	}
	var n int
	if _, err := fmt.Sscanf(env.Code.String(), "%d", &n); err != nil {
		return 0, false
	}
	return n, true
}
