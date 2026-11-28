// zcode-cpa-plugin — CLIProxyAPI native provider plugin for Z.AI / BigModel
// GLM coding-plan + start-plan subscriptions ("zcode-api" port).
//
// Package main is required: the host loads this library via dlopen and calls
// the exported C ABI below. Build with:
//
//	go build -buildmode=c-shared -o plugins/$(go env GOOS)/$(go env GOARCH)/zcode-v0.1.0$(ext) .
package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);

static const cliproxy_host_api* stored_host;

static void store_host_api(const cliproxy_host_api* host) {
	stored_host = host;
}

static int call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	if (stored_host == NULL || stored_host->call == NULL) {
		return 1;
	}
	return stored_host->call(stored_host->host_ctx, method, request, request_len, response);
}

static void free_host_buffer(void* ptr, size_t len) {
	if (stored_host != NULL && stored_host->free_buffer != NULL && ptr != NULL) {
		stored_host->free_buffer(ptr, len);
	}
}
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"net/http"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if plugin == nil {
		return 1
	}
	C.store_host_api(host)
	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.cliproxyPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeResponse(response, errorEnvelope(pluginabi.ErrorCodeRequestScoped, "method is required"))
		return 1
	}
	var requestBytes []byte
	if request != nil && requestLen > 0 {
		requestBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}
	raw, errHandle := handleMethod(C.GoString(method), requestBytes)
	if errHandle != nil {
		writeResponse(response, errorEnvelope("plugin_error", errHandle.Error()))
		return 1
	}
	writeResponse(response, raw)
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, len C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
	_ = len
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	shutdownRuntime()
}

func handleMethod(method string, request []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return okEnvelope(pluginRegistration(request, method == pluginabi.MethodPluginRegister))

	case pluginabi.MethodPluginQuiesce:
		quiesceRuntime()
		return okEnvelope(struct{}{})
	case pluginabi.MethodPluginShutdown:
		shutdownRuntime()
		return okEnvelope(struct{}{})

	case pluginabi.MethodAuthIdentifier:
		return okEnvelope(authIdentifierResponse())

	case pluginabi.MethodAuthParse:
		var req pluginapiAuthParseRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode auth.parse request: %w", err)
		}
		return okEnvelope(handleAuthParse(req))

	case pluginabi.MethodAuthLoginStart:
		var req pluginapi.AuthLoginStartRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode auth.login.start request: %w", err)
		}
		resp, err := handleLoginStart(req)
		if err != nil {
			return errorEnvelopeFull("login_start_failed", err.Error(), http.StatusBadRequest, 0), nil
		}
		return okEnvelope(resp)

	case pluginabi.MethodAuthLoginPoll:
		var req pluginapi.AuthLoginPollRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode auth.login.poll request: %w", err)
		}
		return okEnvelope(handleLoginPoll(req))

	case pluginabi.MethodAuthRefresh:
		var req pluginapi.AuthRefreshRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode auth.refresh request: %w", err)
		}
		return okEnvelope(handleAuthRefresh(req))

	case pluginabi.MethodModelStatic, pluginabi.MethodModelForAuth:
		if method == pluginabi.MethodModelForAuth {
			var req pluginapi.AuthModelRequest
			if err := json.Unmarshal(request, &req); err != nil {
				return nil, fmt.Errorf("decode model.for_auth request: %w", err)
			}
			return okEnvelope(handleModelsForAuth(req))
		}
		return okEnvelope(handleStaticModels())

	case pluginabi.MethodModelRegister:
		return okEnvelope(modelRegistrationResponse())

	case pluginabi.MethodExecutorIdentifier:
		return okEnvelope(map[string]string{"identifier": executorID})

	case pluginabi.MethodExecutorExecute:
		var req pluginapi.ExecutorRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode executor.execute request: %w", err)
		}
		resp, execErr := handleExecute(req)
		if execErr != nil {
			return errorEnvelopeFull(execErr.Code, execErr.Message, execErr.HTTPStatus, execErr.RetryAfter), nil
		}
		return okEnvelope(resp)

	case pluginabi.MethodExecutorExecuteStream:
		var req rpcExecutorStreamRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode executor.execute_stream request: %w", err)
		}
		resp, execErr := handleExecuteStream(req.ExecutorRequest, req.StreamID)
		if execErr != nil {
			return errorEnvelopeFull(execErr.Code, execErr.Message, execErr.HTTPStatus, execErr.RetryAfter), nil
		}
		// Chunks flow asynchronously via host.stream.emit with the request's
		// stream_id; the response carries only the initial headers.
		return okEnvelope(streamWireResponse{Headers: resp.Headers})

	case pluginabi.MethodExecutorCountTokens:
		return errorEnvelope(pluginabi.ErrorCodeNotImplemented, "zcode upstream has no token counting endpoint"), nil

	case pluginabi.MethodExecutorHTTPRequest:
		return errorEnvelope(pluginabi.ErrorCodeNotImplemented, "zcode plugin does not implement passthrough HTTP"), nil

	case pluginabi.MethodQuotaIdentifier:
		return okEnvelope(quotaIdentifier())
	case pluginabi.MethodQuotaDescribe:
		return okEnvelope(quotaDescribe())
	case pluginabi.MethodQuotaFetch:
		var req pluginapi.QuotaFetchRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode quota.fetch request: %w", err)
		}
		resp, err := quotaFetch(req)
		if err != nil {
			return errorEnvelopeFull("quota_fetch_failed", err.Error(), http.StatusBadGateway, 0), nil
		}
		return okEnvelope(resp)
	case pluginabi.MethodQuotaReset:
		return okEnvelope(quotaReset())

	case pluginabi.MethodUsageHandle:
		if err := handleUsageRecord(request); err != nil {
			return nil, err
		}
		return okEnvelope(struct{}{})

	case pluginabi.MethodManagementRegister:
		return okEnvelope(managementRegistration())
	case pluginabi.MethodManagementHandle:
		var req pluginapi.ManagementRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return nil, fmt.Errorf("decode management.handle request: %w", err)
		}
		resp, err := handleManagement(req)
		if err != nil {
			return errorEnvelopeFull("management_error", err.Error(), http.StatusInternalServerError, 0), nil
		}
		return okEnvelope(resp)

	default:
		return errorEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

// rpcExecutorStreamRequest mirrors internal/pluginhost rpcExecutorRequest: the
// host embeds the stream id the plugin must use for host.stream.emit callbacks.
type rpcExecutorStreamRequest struct {
	pluginapi.ExecutorRequest
	StreamID string `json:"stream_id,omitempty"`
}

// streamWireResponse is the executor.execute_stream result when chunks flow
// asynchronously via host.stream.emit.
type streamWireResponse struct {
	Headers map[string][]string `json:"headers,omitempty"`
}

type pluginapiAuthParseRequest = pluginapi.AuthParseRequest

// pluginRegistration is declared in registration.go.
// handleAuthParse / handleLoginStart / handleLoginPoll / handleAuthRefresh live
// in auth_flow.go; handleStaticModels / handleModelsForAuth in models.go;
// handleExecute / handleExecuteStream in executor.go; management in management.go.

type envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *envelopeError  `json:"error,omitempty"`
}

type envelopeError struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	HTTPStatus        int    `json:"http_status,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
	CredentialScoped  bool   `json:"credential_scoped,omitempty"`
}

func okEnvelope(v any) ([]byte, error) {
	raw, errMarshal := json.Marshal(v)
	if errMarshal != nil {
		return nil, errMarshal
	}
	return json.Marshal(envelope{OK: true, Result: raw})
}

// errorEnvelope builds a failed RPC envelope. Code may carry the pluginabi
// routing codes (credential_quota, transient_rate_limit, ...) that drive CPA's
// cooldown pipeline; HTTPStatus surfaces to the client.
func errorEnvelope(code, message string, httpStatus ...int) []byte {
	status := 0
	if len(httpStatus) > 0 {
		status = httpStatus[0]
	}
	return errorEnvelopeFull(code, message, status, 0)
}

// errorEnvelopeFull adds retry-after guidance.
func errorEnvelopeFull(code, message string, httpStatus, retryAfterSeconds int) []byte {
	raw, _ := json.Marshal(envelope{OK: false, Error: &envelopeError{
		Code:              code,
		Message:           message,
		HTTPStatus:        httpStatus,
		RetryAfterSeconds: retryAfterSeconds,
	}})
	return raw
}

// upstreamError converts an upstream HTTP failure into a routing-aware plugin
// error envelope, mirroring examples/plugin/README.md error handling rules.
func upstreamError(status int, message string, retryAfter int) []byte {
	code := "upstream_error"
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		code = pluginabi.ErrorCodeRequestScoped
		if status == http.StatusUnauthorized {
			// 401 with a coding-plan credential usually means the key/secret or
			// JWT died — credential-scoped so the scheduler rotates accounts.
			code = "credential_invalid"
		}
	case status == http.StatusTooManyRequests:
		code = pluginabi.ErrorCodeTransientRateLimit
	case status == http.StatusNotFound:
		code = pluginabi.ErrorCodeModelNotFound
	}
	raw, _ := json.Marshal(envelope{OK: false, Error: &envelopeError{
		Code:              code,
		Message:           message,
		HTTPStatus:        status,
		RetryAfterSeconds: retryAfter,
	}})
	return raw
}

func writeResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}

// callHost invokes a host callback method over the C ABI (thread-safe; the
// host serializes its own callback dispatch). All CGO use lives in this file.
func callHost(method string, payload []byte) ([]byte, error) {
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	var reqPtr *C.uint8_t
	if len(payload) > 0 {
		reqPtr = (*C.uint8_t)(C.CBytes(payload))
		defer C.free(unsafe.Pointer(reqPtr))
	}
	var response C.cliproxy_buffer
	rc := C.call_host_api(cMethod, reqPtr, C.size_t(len(payload)), &response)
	if rc != 0 {
		if response.ptr != nil {
			raw := C.GoBytes(response.ptr, C.int(response.len))
			C.free_host_buffer(response.ptr, response.len)
			var env struct {
				Error *struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(raw, &env); err == nil && env.Error != nil {
				return nil, fmt.Errorf("host %s: %s (%s)", method, env.Error.Message, env.Error.Code)
			}
			return nil, fmt.Errorf("host %s callback failed", method)
		}
		return nil, fmt.Errorf("host %s callback failed", method)
	}
	if response.ptr == nil {
		return nil, nil
	}
	raw := C.GoBytes(response.ptr, C.int(response.len))
	C.free_host_buffer(response.ptr, response.len)
	return raw, nil
}
