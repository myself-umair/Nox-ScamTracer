import { NextRequest, NextResponse } from "next/server";
import { pruneOldCases } from "@/lib/engine";
import { ensureSchema } from "@/lib/db-ensure";
import { clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * POST /api/case/prune?days=90 (F09 · scheduled retention sweep).
 * Deletes finished cases older than `days` (default 90, clamped 1-3650).
 * Intended for a scheduled cron (e.g. Vercel Cron daily) — safe to
 * re-run: idempotent, and never touches intel feeds or sender sessions.
 */
export async function POST(req: NextRequest) {
  const rl = rateLimit(
    `prune:${clientIp(req.headers.get("x-forwarded-for"), req.headers.get("x-real-ip"))}`,
    5,
    60 * 60 * 1000,
  );
  if (rl.limited) {
    return NextResponse.json(
      { ok: false, message: "Too many prune requests." },
      { status: 429 },
    );
  }
  const days = Math.max(
    1,
    Math.min(3650, Number(req.nextUrl.searchParams.get("days") ?? 90) || 90),
  );
  try {
    await ensureSchema();
    const removed = await pruneOldCases(days);
    return NextResponse.json({ ok: true, pruned: removed, olderThanDays: days });
  } catch (e) {
    console.error("[api/case/prune] failed", e);
    return NextResponse.json({ ok: false, message: "Prune failed." }, { status: 500 });
  }
}
