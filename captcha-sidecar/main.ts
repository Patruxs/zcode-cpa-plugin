/**
 * captcha-solver — standalone sidecar compiled with `bun build --compile`.
 * Wraps zcode-api's happy-dom Aliyun-captcha solver (src/proxy/captcha-happy.ts
 * solveTraceless) behind a one-shot CLI: one process, one token, then exit.
 * Deliberately bypasses CaptchaTokenPool (see README.md).
 *
 *   captcha-solver --app-version 4.0.0 [--timeout-ms 45000] [--store-dir DIR]
 *
 * stdin (optional JSON): {"app_version":"...","timeout_ms":45000,
 *                         "device_mid":"...","origin":"https://zcode.z.ai",
 *                         "store_dir":"..."}
 * stdout on success:     {"ok":true,"verify_param":"...","region":"sgp"}
 * stdout on failure:     {"ok":false,"error":"..."}
 */
import fs from "node:fs";
import { solveTraceless } from "../zcode-api/src/proxy/captcha-happy.ts";

interface SolverInput {
  app_version?: string;
  timeout_ms?: number;
  device_mid?: string;
  origin?: string;
  store_dir?: string;
}

interface CaptchaConfig {
  enabled: boolean;
  prefix: string;
  sceneId: string;
  region: string;
}

const CONFIGS_API = "https://zcode.z.ai/api/v1/client/configs";

async function readStdin(): Promise<string> {
  const chunks: string[] = [];
  for await (const chunk of Bun.stdin.stream() as unknown as AsyncIterable<Uint8Array>) {
    chunks.push(new TextDecoder().decode(chunk));
  }
  return chunks.join("");
}

function argValue(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 ? process.argv[idx + 1] : undefined;
}

async function fetchCaptchaConfig(appVersion: string, timeoutMs: number): Promise<CaptchaConfig | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.min(15_000, Math.max(1000, timeoutMs)));
  try {
    const resp = await fetch(
      `${CONFIGS_API}?app_version=${encodeURIComponent(appVersion)}&platform=darwin-x64`,
      { signal: controller.signal },
    );
    if (!resp.ok) throw new Error(`Captcha config request failed (${resp.status})`);
    const json = (await resp.json()) as { data?: { configs?: { captcha?: CaptchaConfig } } };
    return json?.data?.configs?.captcha ?? null;
  } finally {
    clearTimeout(timer);
  }
}

async function solveOneShot(appVersion: string, totalTimeoutMs: number): Promise<{ verifyParam: string; region: string } | null> {
  const deadline = Date.now() + totalTimeoutMs;
  const cfg = await fetchCaptchaConfig(appVersion, totalTimeoutMs);
  if (!cfg) throw new Error("Captcha config unavailable");
  if (!cfg.enabled || !cfg.region || !cfg.prefix || !cfg.sceneId) return null;

  const maxAttempts = Number(process.env.ZCODE_CAPTCHA_RETRIES || 3);
  let lastErr: unknown = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const remaining = deadline - Date.now();
    if (remaining < 1500) break;
    try {
      const verifyParam = await solveTraceless({
        scene: cfg.sceneId,
        region: cfg.region,
        prefix: cfg.prefix,
        timeoutMs: Math.min(30_000, remaining),
        reuseWindow: true,
      });
      if (verifyParam) {
        return { verifyParam, region: cfg.region };
      }
      lastErr = new Error("solver returned empty verify param");
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr ?? "captcha solve failed"));
}

function finish(payload: Record<string, unknown>, code: number): never {
  fs.writeSync(1, JSON.stringify(payload) + "\n");
  process.exit(code);
}

const raw = await readStdin();
let input: SolverInput = {};
if (raw.trim()) {
  try { input = JSON.parse(raw) as SolverInput; } catch { /* fall back to argv */ }
}

const appVersion = input.app_version ?? argValue("--app-version") ?? "4.0.0";
const timeoutMs = input.timeout_ms ?? Number(argValue("--timeout-ms") ?? 45000);

if (input.device_mid) process.env.ZCODE_IDENTITY_DEVICE_MID = input.device_mid;
if (input.store_dir ?? argValue("--store-dir")) process.env.ZCODE_PROXY_STORE_DIR = input.store_dir ?? argValue("--store-dir");
if (input.origin) process.env.ZCODE_PROXY_ORIGIN = input.origin;

const budget = setTimeout(() => process.exit(3), timeoutMs + 5000);
try {
  const token = await solveOneShot(appVersion, timeoutMs);
  clearTimeout(budget);
  if (!token || !token.verifyParam) {
    finish({ ok: false, error: "solver returned no verify param" }, 1);
  }
  finish({ ok: true, verify_param: token.verifyParam, region: token.region }, 0);
} catch (err) {
  clearTimeout(budget);
  finish({ ok: false, error: String((err as Error)?.message ?? err) }, 1);
}
