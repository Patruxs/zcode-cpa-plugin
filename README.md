# zcode-cpa-plugin

A **CLIProxyAPI (CPA) native provider plugin** that turns your Z.AI / BigModel **GLM Coding Plan** subscription (and claimed start-plan trials) into standard OpenAI / Anthropic / Gemini / Responses endpoints served by CPA.

This is a Go port of [TriDefender/zcode-api](https://github.com/TriDefender/zcode-api) onto the [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) plugin SDK (C ABI, schema v10). It uses **the same OAuth login process as the official ZCode client**, auto-claims trial plans, and proxies completions with the official client's identity/trace headers and Client Request Signing V4.

```
Claude Code / Codex CLI / Cherry Studio / Cline / any OpenAI- or Anthropic-speaking client
        │
        ▼
┌─────────────────────────────┐        ┌──────────────────────────────┐
│ CLIProxyAPI                 │  RPC   │ zcode.dylib (this plugin)    │
│  - protocol translation     │◄──────►│  - OAuth poll login          │
│  - scheduling, cooldowns    │        │  - Client Signing V4         │
│  - request logging, proxies │        │  - auto-claim scheduler      │
└─────────────────────────────┘        └──────────────┬───────────────┘
                                                      ▼
                                    api.z.ai / open.bigmodel.cn / zcode.z.ai
```

## Features

| Feature | Status |
|---|---|
| OAuth login `zai` (international, chat.z.ai) | ✅ live-verified |
| OAuth login `zai-cn` (BigModel / China, zchat.z.ai) | ✅ live-verified |
| Automatic key provisioning (`zcode-api-key` + secret via the biz chain) | ✅ |
| Completion: coding-plan plane (`api.z.ai/api/anthropic`, `open.bigmodel.cn/api/anthropic`) | ✅ |
| Completion: start-plan plane (`zcode.z.ai/api/v1/zcode-plan/…`, claimed trials) | ✅ (see captcha note) |
| Client Request Signing V4 (HKDF → HMAC handshake → Ed25519 + PoW, VERIFY retry ladder, project-JWT mint for the BigModel family) | ✅ |
| Auto-claim trial/weekend plans (billing preview + marketing banner, hold/cooldown scheduler) | ✅ |
| Aliyun captcha solving for the start-plan + claim planes (sidecar solver, token pool TTL 90 s, challenge retry) | ✅ (see [captcha-sidecar/](captcha-sidecar/README.md)) |
| ZCode 4.0.0 client fingerprint (identity + trace headers, `x-api-key` + Bearer on start-plan, `anthropic-beta`, canonical `GLM-*` model ids), aligned with [D3-vin/Zcode2Api](https://github.com/D3-vin/Zcode2Api) | ✅ |
| `metadata.user_id` injection, string → text-block content, `max_tokens ≤ 131072`, `thinking: adaptive → enabled` | ✅ |
| Gateway envelopes answered with HTTP 200 (`{"code":1005,"msg":"exceed quota limit"}`, empty `{"code":0}`) mapped to routing errors → CPA cooldown / failover | ✅ |
| Hot-reload safe: `plugin.quiesce` / `plugin.shutdown` stop every background loop and solver process (see [Updating without a restart](#updating-without-a-restart)) | ✅ |
| Anthropic `cache_control` canonicalization (clear + mark-last-block) | ✅ |
| Start-plan ZCode system-preamble injection (gateway 3012 protection) | ✅ |
| Usage tracking: `UsageAttribution` on every execution (CPA usage panel maps records to this provider's credentials) + plugin-side per-credential/model/day aggregation via the `usage_plugin` capability | ✅ |
| Management UI resources: `/v0/resource/plugins/zcode/{status,usage,quota}` | ✅ |
| Multi-account rotation / cooldown / proxy policy | ✅ (inherited from CPA) |

## Build

Requirements: Go ≥ 1.26 with CGO enabled (Xcode CLT on macOS, gcc on Linux). Linux release builds use Docker; the captcha solver needs [bun](https://bun.sh) 1.3.9.

```bash
make build                    # host OS → zcode-v<ver>.dylib (macOS) / .so (Linux)
make build-linux ARCH=amd64   # dist/zcode-v<ver>-linux-amd64.so, built in golang:1.26-bookworm
make dist ARCH=amd64          # linux plugin + captcha-solver + checksums.txt in dist/
```

`make build-linux` exists because the server copy must be linked against an old enough glibc: the bookworm image yields a library needing only `GLIBC ≤ 2.34`, so it loads in CPA images based on Ubuntu 22.04 and newer. The version comes from `pluginVersion` in `state.go` (`make version`).

Output naming follows the CPA discovery rules (`<pluginID>[-v<version>]<ext>`):

```
plugins/<GOOS>/<GOARCH>/zcode-v0.1.0.so
```

## Install

1. Copy the library into your CPA plugins dir:

```bash
make install PLUGINS_DIR=~/.cli-proxy-api/plugins
# → ~/.cli-proxy-api/plugins/darwin/arm64/zcode-v0.1.0.dylib
```

2. Enable plugins in CPA `config.yaml`:

```yaml
config-version: 8

plugins:
  enabled: true
  dir: "~/.cli-proxy-api/plugins"
  configs:
    zcode:
      enabled: true
      priority: 10
      plan: "coding-plan"        # coding-plan | start-plan
      app_version: "4.0.0"       # ZCode client version to impersonate
      client_signing: true
      claim:
        enabled: true
        origin: "https://zcode.z.ai"
        poll_interval_minutes: 5
        cooldown_minutes: 10
        plan_id: ""              # pin a plan id, or empty = highest priority
        language: "zh-CN"
```

3. Restart CPA. You should see in the log:

```
pluginhost: plugin registered plugin_id=zcode plugin_name=zcode version=0.1.0
zcode plugin registered (plan=coding-plan, claim on=true)
```

## Login (OAuth)

Both identifiers are exposed as CPA OAuth login entries: **`zai`** and **`zai-cn`**.

### Management API (works for every CPA UI/CLI)

```bash
# 1. get the login URL (open it in any browser)
curl -s -H "Authorization: Bearer $MANAGEMENT_KEY" \
  http://127.0.0.1:8317/v0/management/zai-auth-url
# → {"status":"ok","url":"https://chat.z.ai/api/oauth/authorize?…","state":"zcodelogin-…"}

# 2. poll until authorized (the browser page records the authorization
#    server-side, then bounces to zcode://oauth/callback — safe to ignore)
curl -s -H "Authorization: Bearer $MANAGEMENT_KEY" \
  "http://127.0.0.1:8317/v0/management/get-auth-status?state=zcodelogin-…"
# → {"status":"wait"} … {"status":"ok","auth_id":…}
```

For the China/BigModel plan use `zai-cn-auth-url` (it authorizes via `zchat.z.ai` and walks the `bigmodel.cn` biz chain). On success the credential file lands in your `oauth.auth-dir` (e.g. `zai-zc1234ab.json`):

```json
{
  "type": "zai",
  "provider": "zai",
  "api_key": "…………",
  "secret": "…………",
  "jwt": "<zcode.z.ai start-plan JWT>",
  "user_id": "…"
}
```

`zai-cn` additionally stores `oauth_access_token` (the linked BigModel token) and may fold the secret into `api_key` (`id.secret`), mirroring the upstream resolver.

### Drop-in credential files

Any JSON file in the auth dir with `"type": "zai" | "zai-cn" | "zai_cn" | "bigmodel"` is claimed by the plugin (watcher hot-reloads, no restart needed).

## Use

The plugin declares input format `anthropic`; CPA translates OpenAI / Responses / Gemini / Claude clients automatically. Models: `glm-5.4`, `glm-5.3`, `glm-5.3-flash` (sent upstream as `GLM-5.4`, `GLM-5.3`, `GLM-5.3-Flash` — the gateway treats lowercase ids as unknown).

A start-plan credential without a claimed plan is answered with `{"code":1005,"msg":"exceed quota limit"}`; the plugin reports that as `429 credential_quota`, so CPA cools the credential down and fails over to the next one instead of returning an empty 200.

```bash
curl http://127.0.0.1:8317/v1/chat/completions \
  -H "Authorization: Bearer $CLIENT_KEY" -H "Content-Type: application/json" \
  -d '{"model":"glm-5.3","messages":[{"role":"user","content":"hello"}]}'

curl http://127.0.0.1:8317/v1/messages \
  -H "x-api-key: $CLIENT_KEY" -H "anthropic-version: 2023-06-01" -H "Content-Type: application/json" \
  -d '{"model":"glm-5.3-flash","max_tokens":256,"messages":[{"role":"user","content":"hello"}]}'
```

### Claude Code / Codex CLI example

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8317
export ANTHROPIC_AUTH_TOKEN=$CLIENT_KEY
claude  # model glm-5.3
```

## Auto-claim

When `claim.enabled` (default **true**) a background scheduler inside the plugin, per stored credential with a JWT:

1. polls `GET /api/v1/zcode-plan/billing/preview` + `GET /api/v1/marketing/touch` every `poll_interval_minutes`;
2. claims the configured `plan_id` or the highest-priority plan via `POST /api/v1/zcode-plan/billing/claim`;
3. on success / `already_claimed` holds until the plan's `ends_at`; `quota_exhausted` holds until the server-provided window; captcha / network failures cool down for `cooldown_minutes`; `login_required` pauses that credential for 1 h.

Claim results appear in the CPA log (`zcode claim: …`) and in the status resource.

## Captcha

The Aliyun Captcha V3 gate is enforced upstream on the **start-plan** LLM plane and the **claim** plane. The plugin ships a sidecar solver that reuses the zcode-api happy-dom solver verbatim (no browser needed — it stubs Canvas/WebGL with fixed fingerprints and drives the real Aliyun SDK JS):

```bash
make solver                       # fetches the pinned zcode-api (make zcode-api), → captcha-sidecar/captcha-solver
cp captcha-sidecar/captcha-solver ~/.zcode-cpa-plugin/captcha-solver
```

Behavior:

- The plugin polls the campaign gate from `zcode.z.ai/api/v1/client/configs` (1 h cache, last-good fallback). Gate off → no captcha headers; gate on → the executor pre-acquires a token from the pool (45 s budget) and a failed acquisition answers `503 captcha_solver_failed` instead of a doomed captcha-less send.
- `skip_model_request: true` in that config (the current server value) means chat requests carry no captcha headers at all; only claims solve. The background pool refills only while chat requires captcha.
- Claims attach `X-Aliyun-Captcha-Verify-Param` / `-Region` in the official header order.
- An upstream challenge (`x-aliyun-captcha-verify-param` header or biz `3007`) triggers one retry with a fresh token (captcha-retry.ts semantics).
- The pool refills in the background (target `captcha.pool_size`, default 3; TTL 90 s). Each solve is a one-shot sidecar process: it solves in-process (no worker threads), prints one JSON line and exits — typically 2–7 s. The process is killed when its budget runs out or the plugin stops.
- Without the solver binary installed the plugin fails claims/start-plan requests with a clear install hint; the coding-plan plane never needs captcha.
- Config: `captcha: {enabled: true, solver_path: "", timeout_ms: 45000, pool_size: 3}`.

## Usage

Two layers:

1. **CPA usage pipeline** — completions through the plugin are recorded by the host automatically (tokens, latency, TTFT, failures) and appear in the CPA management panel's usage statistics. The executor attaches `UsageAttribution` (`auth_index`, `auth_type=oauth`, `source=Z.AI Coding Plan`) so records map to the right credential.

2. **Plugin-side aggregate** — the `usage_plugin` capability folds every usage record into per-credential × model × day counters (14-day lookback): requests, failures, input/output/reasoning/cached/total tokens, latency and TTFT totals. Inspect via:

```bash
curl -s http://127.0.0.1:8317/v0/resource/plugins/zcode/usage | jq
```

GLM plan **quota windows** (5-hour/weekly limits) and start-plan **balance** are separate: `GET /v0/management/zcode/quota` (management key required).

## Deploy to a VPS (linux amd64/arm64)

Build the linux artifacts with `make dist ARCH=amd64` (needs Docker and bun), or push a `v*` tag and let `.github/workflows/build.yml` build every platform and attach them to a GitHub release:

```
dist/
├── zcode-v0.1.0-linux-amd64.so
├── captcha-solver-linux-x64
└── checksums.txt
```

Then on the VPS:

```bash
./install.sh dist
# or: ./install.sh --from-release v0.1.0
```

`install.sh` places `plugins/<os>/<arch>/zcode-v0.1.0.so` and `~/.zcode-cpa-plugin/captcha-solver`, verifies sha256, and prints the config snippet. Add it to the CPA `config.yaml` and log in via the management API.

> If CPA runs in Docker, bind-mount the plugins dir and the solver into the container and point `plugins.dir` / `captcha.solver_path` at the mounts.

### Disable core dumps on the host

The solver is a Bun binary that maps ~70 GB of virtual memory. If it ever crashes while core dumps are enabled (Docker containers default to `ulimit -c unlimited`, Ubuntu pipes cores to apport), every crash writes a multi-GB core file and can fill the disk. Turn core dumps off on the host:

```bash
sudo sed -i 's/^enabled=1/enabled=0/' /etc/default/apport && sudo systemctl disable --now apport
printf 'kernel.core_pattern = |/bin/false\nfs.suid_dumpable = 0\n' | sudo tee /etc/sysctl.d/99-disable-coredumps.conf
sudo sysctl --system
```

or at least run the CPA container with `--ulimit core=0`.

### Updating without a restart

CPA never `dlclose`s a Go plugin (a Go runtime cannot be unloaded safely). Every distinct build is loaded from its own content-addressed shadow copy, and the previous image stays mapped until CPA exits. On hot replacement the old image only receives `plugin.quiesce`; when the plugin is disabled it receives `plugin.shutdown`. Both stop the claim scheduler (cancelling in-flight claim requests) and the captcha refill loop (killing a running solver); requests already in flight finish normally.

To roll out a new build:

1. set `plugins.configs.zcode.enabled: false` in `config.yaml` and wait for `pluginhost: plugin unloaded plugin_id=zcode`;
2. replace `plugins/<os>/<arch>/zcode-v<ver>.so`;
3. set `enabled: true` again and wait for `pluginhost: plugin registered plugin_id=zcode`.

When `config.yaml` is bind-mounted into a container as a single file, edit it in place (`sed '…' config.yaml > /tmp/c && cat /tmp/c > config.yaml`) — `sed -i` replaces the inode and the container keeps reading the old file.

Each reload leaves the old image resident (a few threads, ~20–30 MB). Restart CPA occasionally after many reloads to reclaim it.

## Architecture notes

- The plugin is a `c-shared` dynamic library exporting `cliproxy_plugin_init`; it speaks the host's JSON method protocol (schema v10) — see `examples/plugin/` upstream.
- Executor upstream traffic goes through the host bridge (`host.http.do` / `host.http.do_stream`) so CPA request logging, proxy policy and streaming apply.
- Login + claim run on the plugin's own HTTP client. Claim requests and background captcha solves are bound to a context that `plugin.quiesce` / `plugin.shutdown` cancel.
- Signing state (private key per origin+credential), login sessions and claim holds live in memory; the device mid persists to `~/.zcode-cpa-plugin/state.json`.
- `executor_model_scope: "oauth"` — models are published per credential; no credential → no models (matches subscription semantics).

### Wire compatibility (ported from zcode-api)

- OAuth: `POST zcode.z.ai/api/v1/oauth/cli/init` (Bearer = client poll token) → `authorize_url` + desktop interstitial (`/app/oauth/login?redirect=zcode://oauth/callback&app_version=…`[, `&provider=zai_cn`]) → `GET /api/v1/oauth/cli/poll/{flow_id}`; family-folded ready payload (`data.zai` for both zai and zai-cn).
- Key resolution: `api.z.ai/api/auth/z/login` → `getCustomerInfo` (默认机构/默认项目 preferred) → ensure `zcode-api-key` → `api_keys/copy/{id}` (secret **required** for zai; optional for bigmodel).
- Signing V4: newline-joined message templates, base64 signatures, 8-bit PoW, `X-Client-Ts/-Version/-Sig/-Nonce`, `X-App-Id: zcode`, `X-Client-Pow`; handshake `POST {origin}/api/paas/c1f3a7e2/v2/client`; privateCipher = AES-256-GCM (HKDF `ed25519_priv`, AAD = apiKeyId) of a base64 PKCS#8 Ed25519 key.
- Upstream headers: dual `x-api-key` + `Authorization: Bearer` (`{key.secret}` on coding-plan, the JWT on start-plan) + `anthropic-version: 2023-06-01`, `User-Agent: ZCode/{ver} ai-sdk/provider-utils/4.0.27 runtime/node.js/24`, `X-Title: Z Code@electron`, `anthropic-beta: mid-conversation-system-2026-04-07` (start-plan default), the identity set, trace ids incl. `x-zcode-query-source: main_turn` and a session id derived from the device mid, `metadata.user_id` = `{"device_id","account_uuid":"","session_id"}`.

## Development

```bash
make test      # unit tests (HKDF RFC-5869 vector, PoW, body transforms, claim scheduler via httptest,
               # captcha gate/pool, gateway envelopes, quiesce/shutdown lifecycle)
make vet
make smoke     # dlopen smoke test against a fake host (tools/plugintest/);
               # SMOKE_NETWORK=1 also runs the OAuth init against the real zcode.z.ai
make build     # host-OS library
make solver    # captcha-sidecar/captcha-solver (bun; fetches the pinned zcode-api into zcode-api/)
```

Layout:

| File | Role |
|---|---|
| `main.go` | C ABI entry + RPC dispatch + `callHost` bridge |
| `hostclient.go` | `host.http.*` / `host.stream.*` wrappers, SSE scanner |
| `oauth.go` | server-mediated poll login (init/poll/interstitial) |
| `resolver.go` | OAuth token → coding-plan credential (zai + bigmodel chains) |
| `auth_flow.go` | `auth.parse` / `auth.login.*` / `auth.refresh` handlers |
| `signing.go` | Client Request Signing V4 manager |
| `executor.go` | `executor.execute[_stream]` |
| `upstream.go` / `identity.go` | upstream URL + header assembly |
| `body.go` | anthropic body transforms + start-plan system preamble |
| `claim.go` | claim client + background scheduler |
| `captcha.go` | campaign gate + sidecar solver spawn + token pool |
| `usage.go` | usage aggregation (usage_plugin capability) + attribution |
| `models.go` / `management.go` / `state.go` / `config.go` | catalog, resources, runtime, config |

## License

[CC BY-NC-SA 4.0](LICENSE) — non-commercial use only, adaptations must carry the same license.

This project adapts [TriDefender/zcode-api](https://github.com/TriDefender/zcode-api) (CC BY-NC-SA 4.0), and the ZCode 4.0.0 fingerprint follows [D3-vin/Zcode2Api](https://github.com/D3-vin/Zcode2Api) (Educational Use License). Attributions, changes and the upstream notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Every `captcha-solver` binary embeds zcode-api code.

Not affiliated with, endorsed by, or sponsored by Z.AI, Zhipu AI or Alibaba Cloud. Using unofficial clients against the ZCode service may violate its terms and can get accounts restricted; use it with your own account and at your own risk.
