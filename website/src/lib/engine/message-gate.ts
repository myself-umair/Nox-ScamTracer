// ── ScamTracer · AI message gate (relevance + context read) ────────
// Plain-text messages with no extractable indicators (no URL, phone,
// IP or hash) are the ambiguous class: they might be a scam script, a
// casual chat, or nonsense. One cheap, cached AI call decides:
//
//   reject      → not scam material (chat, jokes, homework…) — Nox
//                 politely declines instead of faking an investigation.
//   investigate → continue into the deterministic engine, and attach
//                 Nox's CONTEXT READ (interpretation + what could not
//                 be verified) to the case file.
//
// Hard rules: the AI never sets the verdict, score, or findings. On any
// AI failure the gate OPENS (current deterministic behavior) so the
// engine stays available — the AI accelerates judgment, it never gates
// justice. Results are cached by normalized text hash.

import { createHash } from "node:crypto";
import { chat, extractJson, untrusted } from "@/lib/ai/provider";
import { LANG_NAME, type ResponseLang } from "./language";
import type { Finding } from "./types";

export interface MessageGate {
  action: "investigate" | "reject";
  reason?: string; // user-facing, when rejecting
  assessment?: string; // AI context read, when investigating
  limitations?: string[]; // what could not be verified
  ai: boolean;
}

interface GateJson {
  action?: string;
  reason?: string;
  assessment?: string;
  limitations?: string[];
}

const MAX_GATE_TEXT = 3500;

function normalizeForCache(text: string): string {
  return text.toLowerCase().replace(/\s+/g, " ").trim();
}

function hashText(text: string): string {
  return createHash("sha256").update(normalizeForCache(text)).digest("hex").slice(0, 24);
}

// small in-process cache (complements the provider-level prompt cache)
const GATE_TTL_MS = 10 * 60_000;
const GATE_CACHE_MAX = 300;
const gateCache = new Map<string, { gate: MessageGate; expires: number }>();

function cacheGet(key: string): MessageGate | null {
  const hit = gateCache.get(key);
  if (!hit) return null;
  if (hit.expires < Date.now()) {
    gateCache.delete(key);
    return null;
  }
  return hit.gate;
}

function cacheSet(key: string, gate: MessageGate): void {
  if (gateCache.size >= GATE_CACHE_MAX) {
    const oldest = gateCache.keys().next();
    if (!oldest.done) gateCache.delete(oldest.value);
  }
  gateCache.set(key, { gate, expires: Date.now() + GATE_TTL_MS });
}

function buildPrompt(
  text: string,
  deterministicNotes: string,
  lang?: ResponseLang,
): string {
  const languageRule = lang
    ? `- Write "reason" and "assessment" ENTIRELY in ${LANG_NAME[lang]} — that is the language the user is conversing in, regardless of the submitted text's own language. Keep technical terms natural.
    `
    : `- English or the text's own language for "reason"/"assessment" — match the submitted text's language.`;
  return `You are the intake gate of ScamTracer, a scam-investigation service. A user submitted a plain text message (no links, no phone numbers, no file hashes were found in it by the deterministic parser). Decide whether it deserves a full scam investigation.

${untrusted("submitted-text", text)}
${deterministicNotes}

Respond with ONLY valid JSON (no markdown fences):
{
  "action": "investigate" | "reject",
  "reason": "only when action=reject: one friendly sentence explaining Nox investigates scams, not this",
  "assessment": "only when action=investigate: 1-3 sentences interpreting the text for a non-technical reader — what pattern it matches (phishing, OTP theft, advance-fee, blackmail, impersonation, gambling, ...) and why it does or does not fit a known scam shape. Ground claims in the text itself. If it looks like ordinary marketing or a benign notification, say so plainly.",
  "limitations": ["only when action=investigate: 0-3 short strings naming what could NOT be verified, e.g. 'no sender identity available', 'no link present to technically check'"]
}

Rules:
- REJECT only when it is clearly NOT scam material: casual conversation, jokes, homework, code help, news discussion, questions about Nox itself, gibberish.
- Short but manipulative texts ("Your account is locked. Verify now.", "Send the OTP") are scam material — INVESTIGATE them.
- Ads, promos, and official-looking notifications are borderline: INVESTIGATE (the engine will grade severity).
- Never invent facts. No emoji.${languageRule}`;
}

/**
 * Gate an indicator-less text message. Never throws — on any failure it
 * returns { action: "investigate", ai: false } so the deterministic
 * engine proceeds exactly as it would have without AI.
 *
 * `lang` — the language the verdict will be delivered in (conversation
 * context when the caller has it). The gate's own explanation (and its
 * cache slot) then follows that language, so an English conversation
 * never gets a Roman-Urdu AI interpretation of an Urdu specimen.
 */
export async function gateMessage(
  text: string,
  deterministicFindings: Finding[] = [],
  lang?: ResponseLang,
): Promise<MessageGate> {
  const clipped = text.slice(0, MAX_GATE_TEXT);
  const key = lang ? `gate:${lang}:${hashText(clipped)}` : `gate:${hashText(clipped)}`;
  const cached = cacheGet(key);
  if (cached) return cached;

  const fallback: MessageGate = { action: "investigate", ai: false };

  try {
    const notes = deterministicFindings.length
      ? `Deterministic rules already flagged (titles only — do not contradict, extend on them):\n${deterministicFindings
          .slice(0, 6)
          .map((f) => `- ${f.title}`)
          .join("\n")}`
      : "Deterministic scam-pattern rules found nothing notable in the text.";

    const raw = await chat({
      messages: [
        { role: "system", content: "You are ScamTracer's intake gate. Output JSON only." },
        { role: "user", content: buildPrompt(clipped, notes, lang) },
      ],
      timeoutMs: 14_000,
      maxTokens: 400,
      cacheKey: key,
    });

    const parsed = extractJson<GateJson>(raw);
    if (!parsed) return fallback;

    if (parsed.action === "reject") {
      const reason =
        typeof parsed.reason === "string" && parsed.reason.trim().length > 8
          ? parsed.reason.trim().slice(0, 300)
          : "That doesn't look like something Nox can investigate. Send a suspicious link, message, phone number or file and I'll dig in.";
      const gate: MessageGate = { action: "reject", reason, ai: true };
      cacheSet(key, gate);
      return gate;
    }

    if (parsed.action === "investigate") {
      const assessment =
        typeof parsed.assessment === "string" && parsed.assessment.trim().length > 10
          ? parsed.assessment.trim().slice(0, 700)
          : undefined;
      const limitations = Array.isArray(parsed.limitations)
        ? parsed.limitations
            .filter((l): l is string => typeof l === "string" && l.trim().length > 3)
            .slice(0, 3)
            .map((l) => l.trim().slice(0, 160))
        : undefined;
      const gate: MessageGate =
        assessment || (limitations && limitations.length > 0)
          ? { action: "investigate", assessment, limitations, ai: true }
          : fallback;
      cacheSet(key, gate);
      return gate;
    }

    return fallback;
  } catch {
    // AI unavailable / rate limited / malformed — the gate opens.
    return fallback;
  }
}
