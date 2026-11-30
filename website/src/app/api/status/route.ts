// ── ScamTracer · Runtime self-check endpoint ────────────────────────
//   GET /api/status → what the engine is actually running on
//
// Answers the deployment questions honestly instead of guessing:
//   · database  — is it the local SQLite file (ephemeral on Vercel) or
//                 a persistent remote libSQL/Turso database, and can it
//                 be reached right now?
//   · ai        — provider failover chain (gemini → groq → glm) with
//                 REAL, request-derived health per provider (green /
//                 amber / red) and which one is currently serving.
//                 Model ids are never exposed — provider names only.
//   · virustotal— live API with VT_API_KEY, or the cached intel mirror
//   · whatsapp  — Cloud API credentials present (real bot) or dev mode
//
// Read-only, no side effects, never throws.

import { NextResponse } from "next/server";
import { db, databaseInfo } from "@/lib/db";
import { ensureSchema } from "@/lib/db-ensure";
import { aiStatus, providerHealth, PROVIDER_LABELS } from "@/lib/ai/provider";
import { clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request): Promise<NextResponse> {
  const rl = rateLimit(
    `status:${clientIp(
      req.headers.get("x-forwarded-for"),
      req.headers.get("x-real-ip"),
    )}`,
    60,
    60_000,
  );
  if (rl.limited) {
    return NextResponse.json(
      { ok: false, message: "Too many status checks. Try again in a minute." },
      { status: 429 },
    );
  }

  // ── database: mode + live reachability probe ─────────────────────
  // Same resolution logic the app itself uses (src/lib/db.ts) — the
  // reported mode/source always matches reality, including when only
  // the Turso↔Vercel Marketplace TURSO_* variables are present.
  const info = databaseInfo();
  const started = Date.now();
  let reachable = false;
  let caseCount: number | null = null;
  let error: string | null = null;
  try {
    // a fresh remote database may not have the tables yet — the runtime
    // bootstrap creates them (idempotent, memoized per process)
    await ensureSchema();
    caseCount = await db.scanCase.count();
    reachable = true;
  } catch (e) {
    error = e instanceof Error ? e.message.slice(0, 240) : "unknown error";
  }
  const latencyMs = Date.now() - started;

  const dbHint =
    info.mode === "unconfigured"
      ? "No database is configured. Connect Turso from the Vercel Marketplace (Project → Storage → Turso), or set DATABASE_URL + DATABASE_AUTH_TOKEN in Settings → Environment Variables, then redeploy."
      : info.mode === "turso" && !reachable
        ? `Turso database ${info.host ?? "(unknown host)"} answered with an error. The runtime schema bootstrap retries automatically on every request; also check the URL/token env vars. If the tables were just created, refresh in a moment.`
        : info.mode === "sqlite-local"
          ? "Ephemeral local SQLite — data will NOT survive serverless deploys. Use Turso in production."
          : null;

  // ── AI providers — real health from the failover registry ────────
  // The registry is updated by every actual request outcome, so "connected"
  // here means "the last real call succeeded" — not just "a key exists".
  const ai = aiStatus();
  const health = providerHealth();

  // ── VirusTotal + WhatsApp Cloud API gates ────────────────────────
  const vtConfigured = Boolean(process.env.VT_API_KEY?.trim());
  const waConfigured = Boolean(
    process.env.WHATSAPP_TOKEN?.trim() && process.env.WHATSAPP_PHONE_NUMBER_ID?.trim(),
  );

  return NextResponse.json(
    {
      ok: true,
      database: {
        mode: info.mode, // "turso" | "sqlite-local" | "unconfigured"
        source: info.source, // which env var supplied the URL
        host: info.host, // token-free remote host (null when local)
        token: info.hasAuthToken, // boolean only — the value is never exposed
        persistent: info.mode === "turso",
        reachable,
        latencyMs,
        caseCount,
        error,
        hint: dbHint,
      },
      ai: {
        provider: ai.provider, // "auto" | "gemini" | "groq" | "glm" | "none"
        configured: ai.configured,
        active: ai.active, // provider serving right now (id only)
        // provider names only — model ids are never exposed to the UI
        providers: (["gemini", "groq", "glm"] as const).map((k) => ({
          id: k,
          label: PROVIDER_LABELS[k],
          configured: health[k].configured,
          state: health[k].state, // ok | degraded | unreachable | unconfigured
          reason: health[k].reason,
        })),
      },
      virustotal: {
        configured: vtConfigured,
        mode: vtConfigured ? "live-api" : "cached-mirror",
      },
      whatsappCloud: {
        configured: waConfigured,
        mode: waConfigured ? "cloud-api" : "dev-mode",
      },
      runtime: {
        node: process.version,
        env: process.env.NODE_ENV ?? null,
        region: process.env.VERCEL_REGION ?? null,
        time: new Date().toISOString(),
      },
    },
    { headers: { "Cache-Control": "no-store" } },
  );
}
