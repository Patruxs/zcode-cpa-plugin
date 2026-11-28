# captcha-sidecar

Standalone Aliyun-captcha solver binary for the zcode plugin. It wraps the
zcode-api happy-dom solver (`src/proxy/captcha-happy.ts` `solveTraceless`)
behind a one-shot CLI, compiled to a single binary with Bun.

## Build

`main.ts` imports `../zcode-api/src/proxy/captcha-happy.ts`. The Makefile
fetches zcode-api at a pinned commit (`ZCODE_API_REF`) into `zcode-api/` at
the repo root — upstream `main` moves and its solver API is not stable.

```bash
make solver                      # host OS → captcha-sidecar/captcha-solver
make solver-linux ARCH=amd64     # → dist/captcha-solver-linux-x64
```

Use bun 1.3.9 (the version the deployed binaries were built and tested with).

## Install

```bash
mkdir -p ~/.zcode-cpa-plugin
cp captcha-sidecar/captcha-solver ~/.zcode-cpa-plugin/captcha-solver
```

(or any path + `captcha.solver_path` in the plugin config)

## Wire contract

```
stdin  : {"app_version":"4.0.0","timeout_ms":45000,"device_mid":"<uuid>"}
stdout : {"ok":true,"verify_param":"…","region":"sgp"}            (exit 0)
       | {"ok":false,"error":"…"}                                  (exit 1)
```

One process = one token. The solver fetches the captcha config
(`/api/v1/client/configs?platform=darwin-x64`), solves in-process with up to 3
attempts inside `timeout_ms`, writes the JSON line and exits immediately. It
starts no worker threads and keeps no token pool; pooling lives on the Go side
(TTL 90 s, target `captcha.pool_size`), which kills the process when its
budget runs out or the plugin stops.

An earlier version routed through zcode-api's `CaptchaTokenPool`: each call
raced 3 worker threads, then kept refilling a 20-token pool for ~30 s before
exiting. Bun 1.3.9 crashed (SIGILL from its crash handler) while terminating
those workers, and with core dumps enabled every crash wrote a multi-GB core
file. Keep the solver one-shot.

License note: the solver embeds zcode-api code (CC BY-NC-SA 4.0) — personal,
non-commercial use with your own subscription.
