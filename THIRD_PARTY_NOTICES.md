# Third-party notices

## ZCode Proxy (TriDefender/zcode-api)

- Source: https://github.com/TriDefender/zcode-api
- Copyright (c) 2026 TriDefender and the ZCode Proxy contributors
- License: Creative Commons Attribution-NonCommercial-ShareAlike 4.0
  International (CC BY-NC-SA 4.0)

The Go plugin ports zcode-api's OAuth login, key resolution, Client Request
Signing V4, body transforms, identity/trace headers, claim client and captcha
gate handling. `captcha-sidecar/main.ts` imports the zcode-api solver source
(`src/proxy/captcha-happy.ts`, pinned at commit
`5b1c1b56e478deced11cc56a9149daa4ce08dabb`), so every `captcha-solver` binary
embeds zcode-api code. zcode-api itself is not vendored in this repository;
`make zcode-api` fetches the pinned commit.

Changes from the original: rewritten in Go against the CLIProxyAPI plugin ABI;
solver wrapped in a one-shot CLI that bypasses the token pool; ZCode 4.0.0
fingerprint; plugin lifecycle and error mapping specific to CLIProxyAPI.

## Zcode2Api (D3-vin/Zcode2Api)

- Source: https://github.com/D3-vin/Zcode2Api

The ZCode 4.0.0 fingerprint (chat and billing headers, canonical `GLM-*`
model ids, request body normalisation, activation events before claim, and the
start-plan system preamble in `assets/zcode_system.json`) follows Zcode2Api.
Its license notice:

```
Educational Use License

Copyright (c) 2024-2026 D3vin

This software is provided for educational and research purposes only.

Permission is granted to use, copy, and modify this software for personal,
educational, and research purposes, provided that this notice is included
in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY ARISING FROM THE USE OF THIS SOFTWARE.

This software is not affiliated with, endorsed by, or sponsored by
Z.AI or Alibaba Cloud. All trademarks belong to their respective owners.
```

## CLIProxyAPI

- Source: https://github.com/router-for-me/CLIProxyAPI
- License: MIT
- Used as a Go module dependency (`sdk/pluginapi`, `sdk/pluginabi`).
