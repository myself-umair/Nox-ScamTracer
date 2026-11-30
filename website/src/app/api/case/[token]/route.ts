import { NextRequest, NextResponse } from "next/server";
import { deleteCase, getCase } from "@/lib/engine";
import { ensureSchema } from "@/lib/db-ensure";
import { clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// F09 · data retention: case deletion is a destructive action — bound it
// per caller like the PDF renderer.
const DELETE_LIMIT = 20;
const DELETE_WINDOW = 5 * 60 * 1000;

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;
  try {
    await ensureSchema();
    const result = await getCase(token);
    if (!result) {
      return NextResponse.json(
        { ok: false, message: "Case not found or expired." },
        { status: 404 },
      );
    }
    return NextResponse.json({ ok: true, case: result });
  } catch (e) {
    console.error("[api/case] failed", e);
    return NextResponse.json({ ok: false, message: "Lookup failed." }, { status: 500 });
  }
}

/**
 * DELETE /api/case/<token> (F09 · retention / right-to-erase).
 * Removes the stored investigation (preview, evidence JSON, verdict,
 * report data). Knowing the unguessable case token is the authorization
 * — the same capability model as the public report links.
 */
export async function DELETE(
  req: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;
  const rl = rateLimit(
    `case-del:${clientIp(req.headers.get("x-forwarded-for"), req.headers.get("x-real-ip"))}`,
    DELETE_LIMIT,
    DELETE_WINDOW,
  );
  if (rl.limited) {
    return NextResponse.json(
      { ok: false, message: "Too many delete requests. Try again in a minute." },
      { status: 429 },
    );
  }
  try {
    await ensureSchema();
    const removed = await deleteCase(token);
    if (!removed) {
      return NextResponse.json(
        { ok: false, message: "Case not found or expired." },
        { status: 404 },
      );
    }
    return NextResponse.json({ ok: true, deleted: true, token });
  } catch (e) {
    console.error("[api/case] delete failed", e);
    return NextResponse.json({ ok: false, message: "Delete failed." }, { status: 500 });
  }
}
