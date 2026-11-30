import { NextRequest, NextResponse } from "next/server";
import { runFileInvestigation, runInvestigation } from "@/lib/engine";
import { ensureSchema } from "@/lib/db-ensure";
import { clientIp, rateLimit, tooManyMessage } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const maxDuration = 30;

// 20 investigations / 5 min / IP — the engine runs live network checks
// and AI narration per scan, so public submissions stay rate-limited.
const LIMIT = 20;
const WINDOW = 5 * 60 * 1000;
// hard payload ceiling (the engine itself rejects text > 4000 chars /
// files > 10 MB; this rejects the transport attempt even earlier)
const MAX_BODY_BYTES = 12 * 1024 * 1024;

export async function POST(req: NextRequest) {
  try {
    const ip = clientIp(
      req.headers.get("x-forwarded-for"),
      req.headers.get("x-real-ip"),
    );
    const rl = rateLimit(`scan:${ip}`, LIMIT, WINDOW);
    if (rl.limited) {
      return NextResponse.json(
        { ok: false, status: "rate_limited", message: tooManyMessage() },
        { status: 429 },
      );
    }

    // investigation persistence needs its tables — bootstrap on cold
    // starts (idempotent, memoized, ~free after the first request)
    await ensureSchema();

    const contentType = req.headers.get("content-type") ?? "";
    const declaredLength = Number(req.headers.get("content-length") ?? 0);
    if (declaredLength > MAX_BODY_BYTES) {
      return NextResponse.json(
        { ok: false, status: "too_large", message: "Payload too large — the engine accepts artifacts up to 10 MB." },
        { status: 413 },
      );
    }

    // ── multipart/form-data: file upload (optional message + channel) ──
    if (contentType.includes("multipart/form-data")) {
      const form = await req.formData();
      const file = form.get("file");
      const message = form.get("message");
      const channel = form.get("channel") === "whatsapp" ? "whatsapp" : "web";

      if (file instanceof File && file.size > 0) {
        const result = await runFileInvestigation(file, channel);
        return NextResponse.json(result, { status: result.ok ? 200 : 422 });
      }

      const msg = typeof message === "string" ? message : "";
      if (!msg.trim()) {
        return NextResponse.json(
          {
            ok: false,
            status: "rejected",
            message: "Nothing was submitted — attach a file or send a text input.",
          },
          { status: 400 },
        );
      }
      const result = await runInvestigation(msg, channel);
      return NextResponse.json(result, { status: result.ok ? 200 : 422 });
    }

    // ── JSON: { input, channel? } ──
    const body = (await req.json().catch(() => null)) as
      | { input?: unknown; channel?: unknown }
      | null;

    const input = typeof body?.input === "string" ? body.input : "";
    const channel = body?.channel === "whatsapp" ? "whatsapp" : "web";

    if (!input.trim()) {
      return NextResponse.json(
        { ok: false, status: "rejected", message: "Nothing was submitted." },
        { status: 400 },
      );
    }

    const result = await runInvestigation(input, channel);
    return NextResponse.json(result, { status: result.ok ? 200 : 422 });
  } catch (e) {
    console.error("[api/scan] failed", e);
    return NextResponse.json(
      { ok: false, status: "error", message: "The engine hit an unexpected snag. Try again." },
      { status: 500 },
    );
  }
}
