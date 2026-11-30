// ── ScamTracer · Durable per-sender case session ────────────────────
// The in-memory case-context map (case-context.ts) resets whenever a
// serverless instance is recycled — on Vercel that means follow-ups
// ("MORE", "REPORT", "PDF bana do") lost their case reference between
// requests and the bot answered "I don't have an investigation...".
// This DB-backed mirror survives instance resets while applying the
// SAME rules as the in-memory context:
//
//   · explicit reset ("clear" / "reset")          → blocked
//   · 5-minute inactivity window                  → blocked
//   · a new investigation re-establishes it       → fresh token
//
// All functions are failure-tolerant: a session-store problem must
// never crash the conversation — the in-memory context and the
// webhook's documented fallbacks still apply.

import { db } from "@/lib/db";
import { INACTIVITY_MS } from "./case-context";
import type { ResponseLang } from "./language";

/**
 * Associate the newest case with this sender (durable mirror of
 * rememberCaseFor). Overwrites any previous token and clears the
 * reset flag — a fresh investigation re-establishes follow-ups.
 */
export async function saveCaseSession(
  senderId: string,
  token: string,
  lang?: ResponseLang,
): Promise<void> {
  const now = new Date();
  try {
    await db.caseSession.upsert({
      where: { senderId },
      create: { senderId, token, lang: lang ?? "en", reset: false, lastActive: now },
      update: { token, ...(lang ? { lang } : {}), reset: false, lastActive: now },
    });
  } catch (e) {
    console.error("[case-session] save failed", e);
  }
}

/**
 * Drop the sender's case reference (durable mirror of clearContextFor —
 * explicit "clear" / "reset"). Database cases stay untouched.
 */
export async function clearCaseSession(senderId: string): Promise<void> {
  const now = new Date();
  try {
    await db.caseSession.upsert({
      where: { senderId },
      create: { senderId, token: null, lang: "en", reset: true, lastActive: now },
      update: { token: null, reset: true, lastActive: now },
    });
  } catch (e) {
    console.error("[case-session] clear failed", e);
  }
}

export type SessionLookup =
  | { kind: "none" } // no session row — caller may use its own fallbacks
  | { kind: "blocked" } // reset / inactive — never resurrect the old case
  | { kind: "token"; token: string }; // resolvable follow-up case

/**
 * Refresh the sender's session activity (durable mirror of the
 * in-memory touch()). Called on EVERY inbound message so a sender who
 * keeps chatting never has their follow-up reference expire out from
 * under them — the 5-minute window measures message activity, not
 * investigation activity. Token, language and the reset flag are
 * untouched; only lastActive moves.
 */
export async function touchCaseSession(senderId: string): Promise<void> {
  const now = new Date();
  try {
    await db.caseSession.updateMany({
      where: { senderId },
      data: { lastActive: now },
    });
  } catch (e) {
    console.error("[case-session] touch failed", e);
  }
}

/**
 * Resolve the sender's follow-up case from the durable session.
 * Returns "none" when no row exists (fresh sender / new device) and
 * "blocked" when a row exists but the reset or inactivity rule forbid
 * reusing it — callers treat "blocked" as "no case" WITHOUT falling
 * back to an older investigation, mirroring the in-memory behavior.
 */
export async function caseTokenFromSession(senderId: string): Promise<SessionLookup> {
  try {
    const row = await db.caseSession.findUnique({ where: { senderId } });
    if (!row) return { kind: "none" };
    if (row.reset) return { kind: "blocked" };
    if (Date.now() - row.lastActive.getTime() > INACTIVITY_MS) {
      return { kind: "blocked" };
    }
    if (!row.token) return { kind: "blocked" };
    return { kind: "token", token: row.token };
  } catch (e) {
    console.error("[case-session] lookup failed", e);
    return { kind: "none" };
  }
}
