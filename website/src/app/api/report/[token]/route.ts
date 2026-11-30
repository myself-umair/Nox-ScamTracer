// ── ScamTracer · Case-file report endpoint ──────────────────────────
//   GET /api/report/<token>             → JSON { ok, html }
//   GET /api/report/<token>?format=html → the HTML document itself
//   GET /api/report/<token>?format=pdf  → the branded PDF document

import { NextRequest, NextResponse } from "next/server";
import { getCase } from "@/lib/engine";
import { ensureSchema } from "@/lib/db-ensure";
import { renderCaseFileReport } from "@/lib/engine/report-template";
import { generateCasePdf } from "@/lib/engine/pdf-report";
import { clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

// PDF rendering is CPU-bound — bound it per caller like the scans
const PDF_LIMIT = 20;
const PDF_WINDOW = 5 * 60 * 1000;

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;
  const format = req.nextUrl.searchParams.get("format") ?? "";
  try {
    await ensureSchema();
    const result = await getCase(token);
    if (!result) {
      return NextResponse.json(
        { ok: false, message: "Case not found or expired." },
        { status: 404 },
      );
    }

    // ── real PDF download ──
    if (format === "pdf") {
      const rl = rateLimit(
        `pdf:${clientIp(req.headers.get("x-forwarded-for"), req.headers.get("x-real-ip"))}`,
        PDF_LIMIT,
        PDF_WINDOW,
      );
      if (rl.limited) {
        return NextResponse.json(
          { ok: false, message: "Too many report downloads in a row. Try again in a minute." },
          { status: 429 },
        );
      }
      const bytes = await generateCasePdf(result);
      return new NextResponse(bytes as unknown as BodyInit, {
        status: 200,
        headers: {
          "Content-Type": "application/pdf",
          "Content-Disposition": `attachment; filename="scamtracer-case-${token}.pdf"`,
          "Cache-Control": "no-store",
        },
      });
    }

    const html = renderCaseFileReport(result);

    if (format === "html") {
      return new NextResponse(html, {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    return NextResponse.json({ ok: true, html });
  } catch (e) {
    // F15 · full diagnostics stay server-side; the response carries a
    // generic message only — internal exception text must never reach
    // the client.
    console.error("[api/report] failed", e);
    return NextResponse.json(
      { ok: false, message: "Report rendering failed. Please try again in a moment." },
      { status: 500 },
    );
  }
}
