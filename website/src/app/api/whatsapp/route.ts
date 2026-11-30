// ── Nox · ScamTracer — WhatsApp demo bot endpoint ───────────────────
// The frontend phone mock and the self-hosted bridge bot both talk to
// this endpoint:
//   POST /api/whatsapp  { message, sender? }  or multipart { message?, file? }
//
// Flow: deterministic language detection → surface router (identity,
// product and follow-up intents are answered from facts and stored
// case data) → only genuine investigations reach the ScamTracer engine.
// Follow-ups ("tell me more", "full report", "PDF bana do") resolve to
// the sender's latest case without repeating any details (spec §16).
// Always answers { ok: true, reply, case?, intent?, lang?, document? }.

import { NextRequest, NextResponse } from "next/server";
import { getCase, resolveCaseReference, runFileInvestigation, runInvestigation } from "@/lib/engine";
import { ensureSchema } from "@/lib/db-ensure";
import type { ScanExit } from "@/lib/engine";
import type { ScanResult } from "@/lib/engine/types";
import { whatsappVerdictText } from "@/lib/engine/nox-voice";
import { routeSurfaceMessage } from "@/lib/engine/surface-router";
import {
  buildDetailsAnswer, buildFullReportText,
} from "@/lib/engine/followups";
import { generateCasePdf } from "@/lib/engine/pdf-report";
import {
  clearContextFor, expireIfInactive, lastCaseTokenFor, rememberCaseFor,
  rememberLangFor, resolveLang,
} from "@/lib/engine/case-context";
import {
  caseTokenFromSession, clearCaseSession, saveCaseSession, touchCaseSession,
} from "@/lib/engine/case-session";
import {
  COPY, detectConversationalLanguage, languageConsistent, type ResponseLang,
} from "@/lib/engine/language";
import { caseRef } from "@/lib/case-ref";
import { clientIp, rateLimit, sanitizeSender } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

// "report <case>" — full internal token or the friendly NOX-… reference
const REPORT_RE = /^report\s+#?(?:nox-)?([a-z0-9]{4,14})\s*$/i;
// conversational session reset — drops the sender's case reference so
// old investigations never bleed into a new one. Database cases,
// evidence and reports are untouched (spec: lightweight, no schema
// changes, nothing deleted from the user's phone).
const RESET_RE = /^(?:clear|reset|restart|start\s+over|new\s+chat|clear\s+chat|reset\s+chat)\s*[!.?]*$/i;
// conversational replies are cheap, investigations are not — bound the
// investigation side per caller (the bridge bot and the demo console
// both talk to this endpoint)
const SCAN_LIMIT = 20;
const SCAN_WINDOW = 5 * 60 * 1000;
const MAX_FILE_BYTES = 10 * 1024 * 1024; // keep in sync with the engine

// F05: the expensive paths are layered:
//   · IP backstop    — every request through this endpoint, per source
//                      IP (a manipulated `sender` cannot bypass it)
//   · CHAT limit     — per sender, BEFORE the AI surface router, so a
//                      spammer cannot burn AI credits
//   · SCAN/FILE caps — per sender, before the engine runs
const IP_LIMIT = 60; // requests / window / IP (bot relays share one IP — its own per-chat limit protects that side)
const CHAT_LIMIT = 40; // conversational turns / window / sender (AI-classified)
const RATE_WINDOW = 5 * 60 * 1000;

/**
 * Lenient JSON extraction: curl-style `-d '{"a":1}' -d '{"b":2}'`
 * concatenates two objects into an invalid body — recover by merging
 * every top-level {...} chunk found in the raw text.
 */
function lenientParse(raw: string): Record<string, unknown> {
  const trimmed = raw.trim();
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return {};
  } catch {
    // fall through to chunk merging
  }
  const merged: Record<string, unknown> = {};
  const chunks = trimmed.match(/\{[^{}]*\}/g) ?? [];
  for (const chunk of chunks) {
    try {
      const parsed = JSON.parse(chunk) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        Object.assign(merged, parsed as Record<string, unknown>);
      }
    } catch {
      // skip malformed chunk
    }
  }
  return merged;
}

/** Engine rejections, in the caller's language, without theatrics. */
function friendlyFailure(
  exit: Extract<ScanExit, { ok: false }>,
  lang: ResponseLang,
  kind: "text" | "file",
): string {
  const copy = COPY[lang];
  if (exit.status === "too_large") {
    // files hit the 10 MB limit; oversized TEXT is truncated by the
    // engine — this branch is defensive for the text path
    return kind === "file" ? copy.tooLarge(10) : copy.tooLongText(4000);
  }
  if (exit.status === "rejected") {
    // the AI gate already writes its rejection in the user's language —
    // keep it when it really is; deterministic rejects fall back to copy
    return languageConsistent(exit.message, lang)
      ? `${exit.message}\n\n${copy.greeting.split(". ").slice(-1)[0]}`
      : copy.irrelevant;
  }
  // needs_clarification / unsupported — deterministic engine messages are
  // English; deliver the honest per-language guidance instead of mixing
  return copy.irrelevant;
}

/**
 * Resolve the case a follow-up refers to: the in-memory sender context
 * first, then the durable DB session (survives serverless instance
 * resets — on Vercel the process memory does not). A blocked session
 * (explicit reset / 5-min inactivity) answers noCase, mirroring the
 * in-memory rules.
 */
async function resolveFollowupCase(sender: string): Promise<ScanResult | null> {
  const token = lastCaseTokenFor(sender) ?? (await (async () => {
    const session = await caseTokenFromSession(sender);
    return session.kind === "token" ? session.token : undefined;
  })());
  if (!token) return null;
  try {
    return await getCase(token);
  } catch (e) {
    console.error("[api/whatsapp] follow-up case lookup failed", e);
    return null;
  }
}

async function buildPdfResponse(
  found: ScanResult,
  lang: ResponseLang,
): Promise<NextResponse> {
  try {
    const bytes = await generateCasePdf(found);
    const b64 = Buffer.from(bytes).toString("base64");
    return NextResponse.json({
      ok: true,
      intent: "followup_pdf",
      lang,
      reply: COPY[lang].pdfCaption(caseRef(found.token)),
      document: {
        filename: `scamtracer-case-${found.token}.pdf`,
        base64: b64,
        mimetype: "application/pdf",
      },
      // demo convenience — same-origin direct download link
      documentUrl: `/api/report/${found.token}?format=pdf`,
      caseToken: found.token,
    });
  } catch (e) {
    console.error("[api/whatsapp] pdf generation failed", e);
    // never fail silently — deliver the full report as text instead
    return NextResponse.json({
      ok: true,
      intent: "followup_report",
      lang,
      reply: buildFullReportText(found, lang),
    });
  }
}

export async function POST(req: NextRequest) {
  try {
    // session/case persistence needs its tables on a fresh remote DB
    await ensureSchema();

    const contentType = req.headers.get("content-type") ?? "";
    const ip = clientIp(
      req.headers.get("x-forwarded-for"),
      req.headers.get("x-real-ip"),
    );

    let message = "";
    let file: File | null = null;
    let sender = "";
    let providerPref = "";

    if (contentType.includes("multipart/form-data")) {
      const declaredLength = Number(req.headers.get("content-length") ?? 0);
      if (declaredLength > MAX_FILE_BYTES + 1024 * 1024) {
        return NextResponse.json({
          ok: true,
          lang: "en",
          reply: COPY.en.tooLarge(Math.round(MAX_FILE_BYTES / (1024 * 1024))),
        });
      }
      const form = await req.formData();
      const f = form.get("file");
      if (f instanceof File && f.size > 0) file = f;
      const m = form.get("message");
      if (typeof m === "string") message = m;
      const s = form.get("sender");
      if (typeof s === "string") sender = s;
      const p = form.get("provider");
      if (typeof p === "string") providerPref = p;
    } else {
      const raw = await req.text();
      const body = lenientParse(raw);
      if (typeof body.message === "string") message = body.message;
      else if (typeof body.input === "string") message = body.input;
      if (typeof body.sender === "string") sender = body.sender;
      if (typeof body.provider === "string") providerPref = body.provider;
    }

    // stable sender identity (F01/F05): the WhatsApp bot now sends the
    // real JID; the value is sanitized (length + charset) so a forged
    // sender can never collide with another user's session key, and an
    // invalid/missing value falls back to the source IP.
    sender = sanitizeSender(sender, ip);

    // F05 · IP backstop — applies to EVERY request before any expensive
    // processing; a client-supplied sender cannot bypass it.
    const ipRl = rateLimit(`wa-ip:${ip}`, IP_LIMIT, RATE_WINDOW);
    if (ipRl.limited) {
      const lang = resolveLang(sender, detectConversationalLanguage(message || ""));
      return NextResponse.json({ ok: true, lang, reply: COPY[lang].rateLimited });
    }

    // 1 · file submission → full file pipeline (no router needed)
    if (file) {
      const rl = rateLimit(`wa-file:${sender}`, SCAN_LIMIT, SCAN_WINDOW);
      if (rl.limited) {
        const lang = resolveLang(sender, detectConversationalLanguage(message || ""));
        return NextResponse.json({ ok: true, lang, reply: COPY[lang].rateLimited });
      }
      const exit = await runFileInvestigation(file, "whatsapp");
      if (exit.ok) {
        const lang = resolveLang(sender, detectConversationalLanguage(message || exit.case.inputPreview), message || exit.case.inputPreview);
        rememberCaseFor(sender, exit.case.token, lang);
        await saveCaseSession(sender, exit.case.token, lang);
        return NextResponse.json({
          ok: true,
          lang,
          reply: whatsappVerdictText(exit.case, lang),
          case: exit.case,
          intent: "scan",
        });
      }
      const lang = resolveLang(sender, detectConversationalLanguage(message || ""), message || "");
      return NextResponse.json({ ok: true, lang, reply: friendlyFailure(exit, lang, "file") });
    }

    const text = message.trim();

    // 2 · language memory + detection (greetings teach the language too).
    // detectConversationalLanguage separates the user's own words from
    // any quoted specimen, so a quoted Roman-Urdu scam under an English
    // question keeps the conversation — and the verdict — in English.
    const detected = detectConversationalLanguage(text);
    const lang = resolveLang(sender, detected, text);
    if (text) rememberLangFor(sender, detected, text);
    // F06 · every message refreshes the durable session activity so the
    // 5-minute inactivity window measures conversation activity, not
    // investigation activity (mirrors the in-memory touch()).
    if (text) void touchCaseSession(sender);

    // 2b · conversational resets — clear the sender's case reference
    // (language memory stays); a 5-minute inactivity gap does the same
    // automatically, so stale cases never bleed into new messages
    expireIfInactive(sender);
    if (text && RESET_RE.test(text)) {
      clearContextFor(sender);
      await clearCaseSession(sender);
      return NextResponse.json({
        ok: true,
        lang,
        intent: "reset",
        reply: COPY[lang].sessionReset,
      });
    }

    // 3 · report <case-id> → deliver the full stored report directly
    //     (full internal token or the friendly NOX-… reference)
    const reportMatch = text ? REPORT_RE.exec(text) : null;
    if (reportMatch) {
      const found = await resolveCaseReference(reportMatch[1]).catch(() => null);
      if (found) {
        return NextResponse.json({
          ok: true,
          intent: "followup_report",
          lang,
          reply: buildFullReportText(found, lang),
          case: found,
        });
      }
      return NextResponse.json({
        ok: true,
        lang,
        reply: COPY[lang].caseNotFound(caseRef(reportMatch[1])),
      });
    }

    // 4 · AI surface router — greetings, identity, product, follow-ups,
    // refusals, off-topic; only genuine "check this" reaches the engine.
    // F05 · the per-sender CHAT limit runs BEFORE the router so the AI
    // call (the expensive part of a conversational turn) is bounded —
    // generous enough that real conversations never hit it.
    const chatRl = rateLimit(`wa-chat:${sender}`, CHAT_LIMIT, RATE_WINDOW);
    if (chatRl.limited) {
      return NextResponse.json({ ok: true, lang, reply: COPY[lang].rateLimited });
    }
    const hasCase = Boolean(lastCaseTokenFor(sender));
    const route = await routeSurfaceMessage(text, {
      hasCase,
      // UI provider selection — validated inside the router; invalid
      // values silently fall back to the automatic failover chain
      preferredProvider: providerPref,
    });

    if (route.intent !== "scan") {
      switch (route.intent) {
        case "followup_details":
        case "followup_report":
        case "followup_pdf": {
          const found = await resolveFollowupCase(sender);
          const flang = route.lang;
          if (!found) {
            return NextResponse.json({ ok: true, lang: flang, reply: COPY[flang].noCase });
          }
          if (route.intent === "followup_details") {
            return NextResponse.json({
              ok: true, intent: route.intent, lang: flang,
              reply: buildDetailsAnswer(found, flang),
              case: found,
            });
          }
          if (route.intent === "followup_report") {
            return NextResponse.json({
              ok: true, intent: route.intent, lang: flang,
              reply: buildFullReportText(found, flang),
              case: found,
            });
          }
          return await buildPdfResponse(found, flang);
        }
        default:
          if (route.reply) {
            return NextResponse.json({
              ok: true, reply: route.reply, intent: route.intent, lang: route.lang,
            });
          }
      }
    }

    // 5 · investigate through the engine (rate-limited per sender)
    const rl = rateLimit(`wa-scan:${sender}`, SCAN_LIMIT, SCAN_WINDOW);
    if (rl.limited) {
      return NextResponse.json({ ok: true, lang, reply: COPY[lang].rateLimited });
    }
    const exit = await runInvestigation(text, "whatsapp", lang);
    if (exit.ok) {
      const c: ScanResult = exit.case;
      rememberCaseFor(sender, c.token, lang);
      await saveCaseSession(sender, c.token, lang);
      return NextResponse.json({
        ok: true,
        reply: whatsappVerdictText(c, lang),
        case: c,
        intent: "scan",
        lang,
      });
    }
    return NextResponse.json({ ok: true, lang, reply: friendlyFailure(exit, lang, "text") });
  } catch (e) {
    console.error("[api/whatsapp] failed", e);
    return NextResponse.json(
      { ok: false, reply: COPY.en.error },
      { status: 500 },
    );
  }
}
