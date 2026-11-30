// ── Nox · ScamTracer — WhatsApp Cloud API webhook ──────────────────
//
//   GET  /api/whatsapp/webhook  → Meta verification handshake
//   POST /api/whatsapp/webhook  → inbound messages → investigations
//
// Meta retries any delivery that doesn't get a 200, so after the
// signature gate this route ALWAYS answers 200. Anything that goes
// wrong is logged server-side and swallowed — a retry-storm from Meta
// helps nobody. Replies are sent through the Graph API (text and
// document messages), never through the webhook response body.
//
// Conversational behavior mirrors /api/whatsapp exactly: deterministic
// identity answers, language matching, contextual follow-ups (MORE /
// REPORT / PDF and their natural-language equivalents), and only
// genuine investigations reach the engine.

import { NextRequest, NextResponse } from "next/server";
import { createHmac, timingSafeEqual } from "node:crypto";
import { db } from "@/lib/db";
import { ensureSchema } from "@/lib/db-ensure";
import { getCase, resolveCaseReference, runInvestigation } from "@/lib/engine";
import {
  buildDetailsAnswer, buildFullReportText,
} from "@/lib/engine/followups";
import { generateCasePdf } from "@/lib/engine/pdf-report";
import { whatsappVerdictText } from "@/lib/engine/nox-voice";
import { routeSurfaceMessage } from "@/lib/engine/surface-router";
import {
  clearContextFor, expireIfInactive, isContextCleared, lastCaseTokenFor,
  rememberCaseFor, rememberLangFor, resolveLang,
} from "@/lib/engine/case-context";
import {
  caseTokenFromSession, clearCaseSession, saveCaseSession, touchCaseSession,
} from "@/lib/engine/case-session";
import {
  COPY, detectConversationalLanguage, type ResponseLang,
} from "@/lib/engine/language";
import { caseRef } from "@/lib/case-ref";
import type { ScanResult } from "@/lib/engine/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

// ── Meta Cloud API webhook payload (the slices Nox cares about) ────

interface MetaPayload {
  object?: string;
  entry?: MetaEntry[];
}
interface MetaEntry {
  id?: string;
  changes?: MetaChange[];
}
interface MetaChange {
  field?: string;
  value?: MetaValue;
}
interface MetaValue {
  messaging_product?: string;
  statuses?: unknown[]; // delivery / read receipts — deliberately ignored
  contacts?: MetaContact[];
  messages?: MetaMessage[];
}
interface MetaContact {
  profile?: { name?: string };
  wa_id?: string;
}
interface MetaMessage {
  id?: string; // wamid.* — used for dedup
  from?: string; // sender wa_id
  type?: string; // "text" | "image" | "audio" | "document" | "reaction" | …
  text?: { body?: string };
}

function isPayload(v: unknown): v is MetaPayload {
  if (typeof v !== "object" || v === null) return false;
  return Array.isArray((v as { entry?: unknown }).entry);
}

// ── Bot copy (professional, language-matched) ──────────────────────

const HELP_TEXT = [
  "NOX · ScamTracer",
  "",
  "I investigate anything suspicious you forward me:",
  "- Links and websites",
  "- Scam messages (paste the text)",
  "- Phone numbers",
  "- IP addresses",
  "- File hashes (SHA-256 and friends)",
  "- Documents and files (up to 10 MB)",
  "",
  "Commands:",
  "HELP — this message",
  "STATUS — engine status",
  "MORE — details on your latest case",
  "REPORT — full report on your latest case",
  "PDF — downloadable PDF report",
  "CLEAR / RESET — start a fresh session (saved cases stay)",
  "",
  "You can also just ask in plain language: \"tell me more\", \"full report\", \"pdf bana do\". Every verdict comes from real checks — Nox doesn't guess.",
].join("\n");

// conversational session reset — drops the sender's case reference so
// old investigations never bleed into a new one. Database cases are
// untouched; nothing on the user's phone is deleted.
const RESET_RE = /^(?:clear|reset|restart|start\s+over|new\s+chat|clear\s+chat|reset\s+chat)\s*[!.?]*$/i;

// ── Dedup: Meta retries deliveries; remember the last 500 ids 10 min

const SEEN_TTL_MS = 10 * 60 * 1000;
const SEEN_MAX = 500;
const seenMessages = new Map<string, number>(); // wamid → expiry

function seenRecently(messageId: string): boolean {
  const now = Date.now();
  const expiry = seenMessages.get(messageId);
  if (expiry !== undefined && expiry > now) return true; // Meta retry
  seenMessages.set(messageId, now + SEEN_TTL_MS);

  for (const [id, exp] of seenMessages) {
    if (exp <= now) seenMessages.delete(id);
  }
  while (seenMessages.size > SEEN_MAX) {
    const oldest = seenMessages.keys().next();
    if (oldest.done) break;
    seenMessages.delete(oldest.value);
  }
  return false;
}

// ── GET · webhook verification handshake ───────────────────────────

export async function GET(req: NextRequest): Promise<NextResponse> {
  const params = req.nextUrl.searchParams;
  const mode = params.get("hub.mode");
  const verifyToken = params.get("hub.verify_token");
  const challenge = params.get("hub.challenge");
  const expected = process.env.WHATSAPP_VERIFY_TOKEN;

  if (
    mode === "subscribe" &&
    expected &&
    verifyToken !== null &&
    tokenEqualsTimingSafe(verifyToken, expected)
  ) {
    // Echo the challenge back — that's the whole handshake.
    return new NextResponse(challenge ?? "", {
      status: 200,
      headers: { "Content-Type": "text/plain" },
    });
  }
  console.warn(
    "[whatsapp] verification failed — check WHATSAPP_VERIFY_TOKEN (mode=%s)",
    mode,
  );
  return new NextResponse("Forbidden", { status: 403 });
}

// ── POST · inbound messages ─────────────────────────────────────────

export async function POST(req: NextRequest): Promise<NextResponse> {
  try {
    // 1 · raw body first — the HMAC must cover the exact bytes Meta sent
    const raw = await req.text();

    // 2 · signature gate
    if (!signatureValid(raw, req.headers.get("x-hub-signature-256"))) {
      console.warn("[whatsapp] invalid X-Hub-Signature-256 — rejecting");
      return new NextResponse("invalid signature", { status: 401 });
    }

    // 2b · session persistence tables on a fresh remote DB
    await ensureSchema();

    // 3 · parse defensively
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      console.warn("[whatsapp] unparseable payload — ignoring");
      return NextResponse.json({ ok: true });
    }
    if (!isPayload(parsed)) {
      console.warn("[whatsapp] payload without entry[] — ignoring");
      return NextResponse.json({ ok: true });
    }

    // 4 · walk entry[].changes[].value — statuses[]-only deliveries
    //     (receipts) simply have no messages and skip the loop below.
    for (const entry of parsed.entry ?? []) {
      for (const change of entry.changes ?? []) {
        const value = change.value;
        if (!value?.messages) continue;
        for (const message of value.messages) {
          try {
            await handleMessage(message);
          } catch (e) {
            console.error("[whatsapp] message handler failed", e);
          }
        }
      }
    }

    return NextResponse.json({ ok: true });
  } catch (e) {
    // Never answer non-200 here — Meta would retry the whole batch.
    console.error("[whatsapp] webhook failed", e);
    return NextResponse.json({ ok: true });
  }
}

// ── Per-message dispatch ────────────────────────────────────────────

async function handleMessage(m: MetaMessage): Promise<void> {
  const from = typeof m.from === "string" ? m.from : "";
  const id = typeof m.id === "string" ? m.id : "";
  if (!from || !id) return;
  if (seenRecently(id)) return; // Meta retry of a message we already handled

  if (m.type === "text") {
    const text = (m.text?.body ?? "").trim();
    if (!text) return;

    // remember the sender's language (greetings teach it too).
    // detectConversationalLanguage separates the user's own words from a
    // quoted specimen — an English question quoting an Urdu scam text
    // keeps the conversation, and the verdict, in English.
    const detected = detectConversationalLanguage(text);
    const lang = resolveLang(from, detected, text);
    rememberLangFor(from, detected, text);
    // F06 · every message refreshes the durable session activity
    void touchCaseSession(from);

    // 5-minute inactivity gap → drop the stale case reference before
    // anything can resolve against it
    expireIfInactive(from);

    const command = text.toUpperCase();
    if (command === "HELP") {
      await sendText(from, HELP_TEXT);
      return;
    }
    if (RESET_RE.test(text)) {
      clearContextFor(from);
      await clearCaseSession(from);
      await sendText(from, COPY[lang].sessionReset);
      return;
    }
    if (command === "STATUS") {
      await sendStatus(from, lang);
      return;
    }
    if (["DETAILS", "MORE"].includes(command)) {
      await sendFollowup(from, lang, "details");
      return;
    }
    if (command === "REPORT") {
      await sendFollowup(from, lang, "report");
      return;
    }
    if (command === "PDF") {
      await sendFollowup(from, lang, "pdf");
      return;
    }

    // explicit case-id report: "report <id>" — full token or NOX-… ref
    const reportMatch = /^report\s+#?(?:nox-)?([a-z0-9]{4,14})\s*$/i.exec(text);
    if (reportMatch) {
      const found = await resolveCaseReference(reportMatch[1]).catch(() => null);
      if (found) {
        await sendText(from, buildFullReportText(found, lang));
        return;
      }
      await sendText(from, COPY[lang].caseNotFound(caseRef(reportMatch[1])));
      return;
    }

    // AI surface router — greetings / identity / product / follow-ups /
    // refusals / off-topic; only genuine "check this" reaches the engine.
    const route = await routeSurfaceMessage(text, {
      hasCase: Boolean(lastCaseTokenFor(from)),
    });

    if (route.intent === "followup_details" || route.intent === "followup_report" || route.intent === "followup_pdf") {
      await sendFollowup(from, lang, route.intent === "followup_details" ? "details" : route.intent === "followup_report" ? "report" : "pdf");
      return;
    }
    if (route.intent !== "scan" && route.reply) {
      await sendText(from, route.reply);
      return;
    }

    // a real submission
    await runScanFor(from, text, lang);
    return;
  }

  // image / audio / document / sticker / reaction … — honesty is a
  // product principle: files ARE supported, but only through the
  // bridge bot (Baileys) which can download media; the Cloud API path
  // here does not fetch media. Say so plainly, in the user's language.
  const lang = resolveLang(from, "en");
  await sendText(from, COPY[lang].nonMedia);
}

async function runScanFor(waId: string, text: string, lang: ResponseLang): Promise<void> {
  await sendText(waId, COPY[lang].ack);

  const exit = await runInvestigation(text, "whatsapp", lang);

  if (exit.ok) {
    rememberCaseFor(waId, exit.case.token, lang);
    await saveCaseSession(waId, exit.case.token, lang);
    await sendText(waId, whatsappVerdictText(exit.case, lang));
    await sendText(waId, COPY[lang].offer);
  } else {
    // needs_clarification | unsupported | rejected | too_large
    await sendText(waId, failureText(exit, lang));
  }
}

function failureText(
  exit: { status: string; message: string },
  lang: ResponseLang,
): string {
  // this path only sees TEXT submissions — oversized text is truncated
  // by the engine, so too_large here is defensive
  if (exit.status === "too_large") return COPY[lang].tooLongText(4000);
  // the AI gate writes rejections in the user's language already
  if (exit.status === "rejected") return exit.message;
  return COPY[lang].irrelevant;
}

async function sendStatus(waId: string, lang: ResponseLang): Promise<void> {
  let count = 0;
  try {
    count = await db.scanCase.count();
  } catch (e) {
    console.error("[whatsapp] count failed", e);
  }
  const base =
    lang === "ro"
      ? `Nox active hai. Ab tak ${count} case file hue hain.`
      : lang === "ur"
        ? `Nox فعال ہے۔ اب تک ${count} کیس فائل ہو چکے ہیں۔`
        : `Nox is on duty. ${count} case${count === 1 ? "" : "s"} on file so far.`;
  await sendText(waId, `${base}\n\n${COPY[lang].offer}`);
}

type FollowupKind = "details" | "report" | "pdf";

async function sendFollowup(waId: string, lang: ResponseLang, kind: FollowupKind): Promise<void> {
  const c = await getLatestCaseFor(waId);
  if (!c) {
    await sendText(waId, COPY[lang].noCase);
    return;
  }
  if (kind === "details") {
    await sendText(waId, buildDetailsAnswer(c, lang));
    return;
  }
  if (kind === "report") {
    await sendText(waId, buildFullReportText(c, lang));
    return;
  }
  // pdf — generate the real document and send it
  try {
    const bytes = await generateCasePdf(c);
    await sendDocument(waId, bytes, `scamtracer-case-${c.token}.pdf`, COPY[lang].pdfCaption(caseRef(c.token)));
  } catch (e) {
    console.error("[whatsapp] pdf delivery failed", e);
    // never fail silently — deliver the full report as text instead
    await sendText(waId, buildFullReportText(c, lang));
  }
}

async function getLatestCaseFor(waId: string): Promise<ScanResult | null> {
  // 1 · the case this sender created (exact association)
  const token = lastCaseTokenFor(waId);
  if (token) {
    try {
      const direct = await getCase(token);
      if (direct) return direct;
    } catch (e) {
      console.error("[whatsapp] case lookup by token failed", e);
    }
  }
  // 1b · the sender reset their session (or went inactive) and has not
  // run a new investigation since — do NOT resurrect an old case from
  // the database fallback; answer noCase instead
  if (isContextCleared(waId)) return null;
  // 1c · durable session mirror — the in-memory map is per serverless
  // instance, so on Vercel a follow-up can land on a fresh instance
  // with empty memory. The DB session applies the same reset and
  // inactivity rules; "blocked" answers noCase without fallbacks.
  const session = await caseTokenFromSession(waId);
  if (session.kind === "token") {
    try {
      const stored = await getCase(session.token);
      if (stored) return stored;
    } catch (e) {
      console.error("[whatsapp] case lookup by session token failed", e);
    }
  }
  if (session.kind === "blocked") return null;
  // F04 · no channel-wide "latest WhatsApp case" fallback — that
  // retrieved the most recent case from ANY sender through the shared
  // bot number, leaking one user's investigation to another. A sender
  // with no resolvable session gets an honest "no case on file".
  return null;
}

// ── Signature validation (HMAC-SHA256 over the raw body) ───────────

/** Constant-time string comparison (F15) — length check first because
 * timingSafeEqual throws on mismatched lengths. */
function tokenEqualsTimingSafe(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function signatureValid(rawBody: string, header: string | null): boolean {
  const secret = process.env.WHATSAPP_APP_SECRET;
  if (!secret) {
    console.warn(
      "[whatsapp] WHATSAPP_APP_SECRET not set — skipping signature check (dev mode)",
    );
    return true;
  }
  if (!header?.startsWith("sha256=")) return false;

  const expected = createHmac("sha256", secret)
    .update(rawBody, "utf8")
    .digest("hex");
  const received = header.slice("sha256=".length).trim().toLowerCase();

  // timingSafeEqual throws on length mismatch — gate it first.
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(received, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

// ── Outbound: text + documents via the Cloud API ────────────────────

async function sendText(to: string, body: string): Promise<void> {
  const token = process.env.WHATSAPP_TOKEN;
  const phoneId = process.env.WHATSAPP_PHONE_NUMBER_ID;

  if (!token || !phoneId) {
    // Dev mode: no credentials — echo to the server log so the whole
    // flow stays testable without a Meta app.
    console.log(`[whatsapp:dev-mode] would send to ${to}: ${body}`);
    return;
  }

  try {
    const res = await fetch(
      `https://graph.facebook.com/v21.0/${phoneId}/messages`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          messaging_product: "whatsapp",
          to,
          type: "text",
          text: { body, preview_url: false },
        }),
      },
    );
    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      console.error(`[whatsapp] send to ${to} failed (${res.status}): ${detail}`);
    }
  } catch (e) {
    console.error("[whatsapp] send error", e);
  }
}

/** Upload a document to the Cloud API media store, return its media id. */
async function uploadDocument(
  bytes: Uint8Array,
  filename: string,
): Promise<string | null> {
  const token = process.env.WHATSAPP_TOKEN;
  const phoneId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  if (!token || !phoneId) return null; // dev mode — handled by caller

  try {
    const form = new FormData();
    form.append("messaging_product", "whatsapp");
    form.append("file", new Blob([bytes as BlobPart], { type: "application/pdf" }), filename);
    form.append("type", "application/pdf");
    const res = await fetch(`https://graph.facebook.com/v21.0/${phoneId}/media`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      console.error(`[whatsapp] media upload failed (${res.status}): ${detail}`);
      return null;
    }
    const json = (await res.json()) as { id?: string };
    return json.id ?? null;
  } catch (e) {
    console.error("[whatsapp] media upload error", e);
    return null;
  }
}

async function sendDocument(
  to: string,
  bytes: Uint8Array,
  filename: string,
  caption: string,
): Promise<void> {
  const token = process.env.WHATSAPP_TOKEN;
  const phoneId = process.env.WHATSAPP_PHONE_NUMBER_ID;

  if (!token || !phoneId) {
    // Dev mode: log the delivery intent; the PDF bytes are real.
    console.log(
      `[whatsapp:dev-mode] would send document ${filename} (${bytes.length} bytes) to ${to}: ${caption}`,
    );
    return;
  }

  const mediaId = await uploadDocument(bytes, filename);
  if (!mediaId) {
    await sendText(to, caption);
    return;
  }

  try {
    const res = await fetch(
      `https://graph.facebook.com/v21.0/${phoneId}/messages`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          messaging_product: "whatsapp",
          to,
          type: "document",
          document: { id: mediaId, filename, caption },
        }),
      },
    );
    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      console.error(`[whatsapp] document send to ${to} failed (${res.status}): ${detail}`);
      await sendText(to, caption);
    }
  } catch (e) {
    console.error("[whatsapp] document send error", e);
    await sendText(to, caption);
  }
}
