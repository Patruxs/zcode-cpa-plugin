// plugintest — smoke-test harness that dlopens the built zcode.dylib and
// drives the CLIProxyAPI plugin C ABI exactly like internal/pluginhost does.
package main

/*
#cgo darwin LDFLAGS: -ldl
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>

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

typedef int (*plugin_init_fn)(const cliproxy_host_api*, cliproxy_plugin_api*);

extern int fakeHostCall(void*, char*, uint8_t*, size_t, cliproxy_buffer*);
extern void fakeHostFree(void*, size_t);

static int invoke_plugin_init(plugin_init_fn fn, const cliproxy_host_api* host, cliproxy_plugin_api* plugin) {
	return fn(host, plugin);
}

static int invoke_plugin_call(cliproxy_plugin_call_fn fn, char* method, uint8_t* req, size_t len, cliproxy_buffer* resp) {
	return fn(method, req, len, resp);
}

static void invoke_plugin_free(cliproxy_plugin_free_fn fn, void* ptr, size_t len) {
	fn(ptr, len);
}

static void invoke_plugin_shutdown(cliproxy_plugin_shutdown_fn fn) {
	fn();
}
*/
import "C"

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// fakeHost simulates the CPA host callback surface: host.http.do /
// host.log / host.stream.* with canned responses, recording every call.
var (
	hostMu       sync.Mutex
	hostCalls    []string
	cannedDoResp = map[string]string{}
	streaming    = false
)

func recordCall(s string) {
	hostMu.Lock()
	hostCalls = append(hostCalls, s)
	hostMu.Unlock()
}

//export fakeHostCall
func fakeHostCall(_ unsafe.Pointer, method *C.char, req *C.uint8_t, reqLen C.size_t, resp *C.cliproxy_buffer) C.int {
	m := C.GoString(method)
	raw := []byte(nil)
	if req != nil && reqLen > 0 {
		raw = C.GoBytes(unsafe.Pointer(req), C.int(reqLen))
	}
	recordCall(fmt.Sprintf("%s %s", m, truncateStr(string(raw), 200)))
	var result string
	switch m {
	case "host.log":
		result = `{}`
	case "host.http.do":
		var payload struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(raw, &payload)
		if canned, ok := cannedDoResp[hostKey(payload.URL)]; ok {
			result = canned
		} else {
			result = `{"StatusCode":200,"Headers":{"content-type":["application/json"]},"Body":"eyJjb2RlIjowfQ=="}`
		}
	case "host.http.do_stream":
		if streaming {
			// wire tags of the real host's rpcHostHTTPStreamResponse
			result = `{"status_code":200,"headers":{"content-type":["text/event-stream"]},"stream_id":"fake-stream-1"}`
		} else {
			result = `{"status_code":401,"headers":{},"stream_id":"fake-stream-1"}`
		}
	case "host.http.stream_read":
		result = `{"Payload":"ZXZlbnQ6IG1lc3NhZ2Vfc3RhcnQK","Done":true}`
	case "host.http.stream_close":
		result = `{}`
	case "host.stream.emit":
		result = `{}`
	case "host.stream.close":
		result = `{}`
	case "host.auth.list":
		result = `{"ok":true,"result":[]}`
	default:
		return 1
	}
	out := C.CBytes([]byte(`{"ok":true,"result":` + result + `}`))
	resp.ptr = out
	resp.len = C.size_t(len([]byte(`{"ok":true,"result":` + result + `}`)))
	return 0
}

//export fakeHostFree
func fakeHostFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

func hostKey(url string) string {
	if strings.Contains(url, "oauth/cli/init") {
		return "init"
	}
	if strings.Contains(url, "billing/preview") {
		return "preview"
	}
	if strings.Contains(url, "billing/claim") {
		return "claim"
	}
	return url
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var (
	pluginAPI C.cliproxy_plugin_api
	handle    unsafe.Pointer
)

func mustDlopen(path string) {
	libPath := C.CString(path)
	defer C.free(unsafe.Pointer(libPath))
	h := C.dlopen(libPath, C.RTLD_NOW|C.RTLD_LOCAL)
	if h == nil {
		err := C.dlerror()
		fmt.Println("dlopen error:", C.GoString(err))
		os.Exit(1)
	}
	handle = h

	sym := C.dlsym(h, C.CString("cliproxy_plugin_init"))
	if sym == nil {
		fmt.Println("missing cliproxy_plugin_init")
		os.Exit(1)
	}
	initFn := C.plugin_init_fn(sym)

	hostAPI := &C.cliproxy_host_api{
		abi_version: 1,
		host_ctx:    nil,
		call:        (C.cliproxy_host_call_fn)(C.fakeHostCall),
		free_buffer: (C.cliproxy_host_free_fn)(C.fakeHostFree),
	}
	rc := C.invoke_plugin_init(initFn, hostAPI, &pluginAPI)
	if rc != 0 {
		fmt.Println("plugin init failed:", rc)
		os.Exit(1)
	}
	fmt.Printf("plugin init ok (abi=%d)\n", pluginAPI.abi_version)

}

func callPlugin(method string, request []byte) map[string]any {
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	var reqPtr *C.uint8_t
	if len(request) > 0 {
		reqPtr = (*C.uint8_t)(C.CBytes(request))
		defer C.free(unsafe.Pointer(reqPtr))
	}
	var resp C.cliproxy_buffer
	rc := C.invoke_plugin_call(pluginAPI.call, cMethod, reqPtr, C.size_t(len(request)), &resp)
	var raw []byte
	if resp.ptr != nil {
		raw = C.GoBytes(resp.ptr, C.int(resp.len))
		C.invoke_plugin_free(pluginAPI.free_buffer, resp.ptr, resp.len)
	}
	fmt.Printf("\n=== %s (rc=%d)\n%s\n", method, rc, truncateStr(string(raw), 600))
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func check(name string, cond bool, detail ...any) {
	if cond {
		fmt.Printf("PASS %s\n", name)
	} else {
		fmt.Printf("FAIL %s %v\n", name, detail)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: plugintest <path-to-dylib>")
		os.Exit(1)
	}
	mustDlopen(os.Args[1])

	// canned zcode.z.ai responses
	cannedDoResp["init"] = `{"StatusCode":200,"Headers":{},"Body":"` + b64(`{"code":0,"data":{"flow_id":"flow-123","poll_token":"srv","authorize_url":"https://chat.z.ai/api/oauth/authorize?client_id=c&state=s","expires_at":9999999999,"poll_interval_sec":2}}`) + `"}`
	cannedDoResp["preview"] = `{"StatusCode":200,"Headers":{},"Body":"` + b64(`{"code":0,"data":{"plans":[{"plan_id":"wk-test","name":"Weekend Test","priority":10,"ends_at":1800000000,"entitlements":[]}]}}`) + `"}`
	cannedDoResp["claim"] = `{"StatusCode":200,"Headers":{},"Body":"` + b64(`{"code":0,"data":{"plan":{"plan_id":"wk-test","starts_at":1700000000,"ends_at":1800000000}}}`) + `"}`
	streaming = true

	// 1. plugin.register with config
	regYAML := b64("enabled: true\npriority: 10\nplan: coding-plan\nlogin_providers:\n    - zai\nclaim:\n    enabled: true\n    poll_interval_minutes: 5\n")
	reg := callPlugin("plugin.register", []byte(`{"config_yaml":"`+regYAML+`","schema_version":10,"multi_auth_providers":true}`))
	check("register ok", reg["ok"] == true)
	result, _ := reg["result"].(map[string]any)
	if result != nil {
		check("register schema_version", fmt.Sprint(result["schema_version"]) == "10", result["schema_version"])
		if caps, ok := result["capabilities"].(map[string]any); ok {
			check("capabilities auth_provider", caps["auth_provider"] == true, caps)
			check("capabilities executor", caps["executor"] == true)
			check("executor_model_scope", caps["executor_model_scope"] == "oauth")
			check("executor_input_formats", fmt.Sprint(caps["executor_input_formats"]) == "[anthropic]")
		}
		if meta, ok := result["metadata"].(map[string]any); ok {
			check("metadata name", meta["Name"] == "zcode" || meta["name"] == "zcode", meta)
		}
	}

	// 2. auth.identifier
	id := callPlugin("auth.identifier", nil)
	check("auth.identifier ok", id["ok"] == true)
	if r, _ := id["result"].(map[string]any); r != nil {
		check("identifiers", fmt.Sprint(r["identifiers"]) == "[zai]", r["identifiers"])
	}

	// 3. model.static
	ms := callPlugin("model.static", nil)
	if r, _ := ms["result"].(map[string]any); r != nil {
		check("models non-empty", fmt.Sprint(r["Models"]) != "[]", r["Models"])
	}

	// 4. auth.login.start — the OAuth init runs on the plugin's own HTTP
	// client (not host.http.do), so it reaches the real zcode.z.ai and cannot
	// use the canned responses. Opt in with SMOKE_NETWORK=1.
	var state string
	if os.Getenv("SMOKE_NETWORK") == "1" {
		ls := callPlugin("auth.login.start", []byte(`{"Provider":"zai","BaseURL":"http://127.0.0.1:8080/v0/management/oauth-callback"}`))
		check("login.start ok", ls["ok"] == true)
		if r, _ := ls["result"].(map[string]any); r != nil {
			u, _ := r["URL"].(string)
			state, _ = r["State"].(string)
			check("login url has interstitial", strings.Contains(u, "zcode.z.ai") && strings.Contains(u, "oauth%2Flogin") && strings.Contains(u, "redirect_uri="), u)
			check("login state non-empty", state != "")
		}
	} else {
		fmt.Println("SKIP auth.login.start (network; set SMOKE_NETWORK=1)")
	}

	// 5. auth.parse with a fake credential
	credJSON := []byte(`{"type":"zai","api_key":"abcd1234.testsecret","jwt":"fake.jwt.value","user_id":"42"}`)
	ap := callPlugin("auth.parse", []byte(`{"Provider":"zai","FileName":"zai-test.json","RawJSON":"`+base64.StdEncoding.EncodeToString(credJSON)+`"}`))
	check("auth.parse ok", ap["ok"] == true)
	if r, _ := ap["result"].(map[string]any); r != nil {
		check("auth.parse handled", r["Handled"] == true, r)
		if auth, ok := r["Auth"].(map[string]any); ok {
			check("auth.parse provider", auth["Provider"] == "zai", auth["Provider"])
			decoded, _ := base64.StdEncoding.DecodeString(fmt.Sprint(auth["StorageJSON"]))
			check("auth.parse storage echo", strings.Contains(string(decoded), "abcd1234"), string(decoded))
		}
	}

	// 6. auth.login.poll — canned host returns "init" canned for the poll? The
	// poll URL differs; without a canned poll response the host fake returns
	// the default 200 {"code":0} body which is "invalid shape" → error path.
	lp := callPlugin("auth.login.poll", []byte(`{"Provider":"zai","State":"`+state+`"}`))
	check("auth.login.poll responds", lp["ok"] == true || lp["error"] != nil, lp)

	// 7. executor.execute with anthropic payload
	payload := []byte(`{"model":"glm-5.3","messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}],"system":[{"type":"text","text":"client system"}]}`)
	ee := callPlugin("executor.execute", []byte(`{"AuthID":"zai/abcd1234","AuthProvider":"zai","Model":"glm-5.3","Format":"anthropic","Stream":false,"Payload":"`+base64.StdEncoding.EncodeToString(payload)+`","StorageJSON":"`+base64.StdEncoding.EncodeToString(credJSON)+`"}`))
	// Without signing-capable fake host the request should still complete via
	// the fake host.http.do canned default 200 {"code":0}.
	check("executor.execute ok", ee["ok"] == true, ee)
	if r, _ := ee["result"].(map[string]any); r != nil {
		check("executor payload returned", r["Payload"] != nil, r)
	}

	// 8. executor.execute_stream (fake host streams one frame)
	es := callPlugin("executor.execute_stream", []byte(`{"AuthID":"zai/abcd1234","AuthProvider":"zai","Model":"glm-5.3","Format":"anthropic","Stream":true,"stream_id":"s1","Payload":"`+base64.StdEncoding.EncodeToString(payload)+`","StorageJSON":"`+base64.StdEncoding.EncodeToString(credJSON)+`"}`))
	check("executor.execute_stream ok", es["ok"] == true, es)

	// 8b. quota.* contract
	qi := callPlugin("quota.identifier", nil)
	check("quota.identifier ok", qi["ok"] == true)
	if r, _ := qi["result"].(map[string]any); r != nil {
		check("quota identifier", r["identifier"] == "zcode", r)
	}
	qd := callPlugin("quota.describe", nil)
	if r, _ := qd["result"].(map[string]any); r != nil {
		check("quota describe providers", fmt.Sprint(r["supported_providers"]) == "[zai zai-cn]", r["supported_providers"])
		check("quota no reset", r["supports_reset"] != true, r) // omitempty drops false; missing = false
	}
	qr := callPlugin("quota.reset", []byte(`{}`))
	if r, _ := qr["result"].(map[string]any); r != nil {
		check("quota reset declined", r["success"] == false, r)
	}
	cred2 := []byte(`{"type":"zai","api_key":"k9.s9","jwt":"fake.jwt"}`)
	qf := callPlugin("quota.fetch", []byte(`{"auth_id":"zai/k9.s9","provider":"zai","storage_json":"`+base64.StdEncoding.EncodeToString(cred2)+`"}`))
	// fake creds → live monitor plane rejects → error envelope is the correct
	// graceful path; ok=true with empty groups would also be acceptable.
	check("quota.fetch responds", qf["ok"] == true || qf["error"] != nil, qf)

	// 9. claim scheduler fired? The scheduler's first tick is 15s after
	// register — sleep to catch it, then check host calls for preview/claim.
	fmt.Println("\nwaiting 20s for claim scheduler first tick…")
	waitSeconds(20)
	hostMu.Lock()
	joined := strings.Join(hostCalls, "\n")
	hostMu.Unlock()
	check("claim scheduler ticked (host.log seen)", strings.Contains(joined, "zcode claim:"), joined)

	C.invoke_plugin_shutdown(pluginAPI.shutdown)
	fmt.Println("\nALL OK")
}

func waitSeconds(n int) {
	time.Sleep(time.Duration(n) * time.Second)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
