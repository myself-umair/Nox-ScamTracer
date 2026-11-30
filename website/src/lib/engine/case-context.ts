// ── ScamTracer · Per-sender case & language context ─────────────────
// Follow-up requests ("tell me more", "PDF bana do") must resolve to
// the sender's most recent investigation without asking them to repeat
// anything. The webhook and the /api/whatsapp demo endpoint both
// register each finished case here, keyed by the sender id, together
// with the sender's detected language so operational replies follow
// the language rule too. In-memory, TTL 24 h, bounded — same lifecycle
// as the WhatsApp session itself (spec section 16.G).
//
// Conversational resets (lightweight, no database changes):
//   · explicit  — "clear" / "reset" / "start over" / "new chat" drop
//     the sender's case reference (clearContextFor). Investigation
//     records, evidence and reports in the database are NEVER touched,
//     and nothing on the user's phone is deleted.
//   · automatic — after 5 minutes of inactivity the case reference is
//     dropped the next time that sender writes (expireIfInactive), so
//     a stale "tell me more" can never resolve against an old case the
//     user has mentally moved on from. Language preference persists.

import { detectConversationalLanguage, type ResponseLang } from "./language";

const TTL_MS = 24 * 60 * 60 * 1000;
const MAX_SENDERS = 600;
/** Inactivity window after which the case reference resets itself. */
export const INACTIVITY_MS = 5 * 60_000;

interface Entry {
  token?: string;
  lang?: ResponseLang;
  expiry: number;
  lastActive: number;
  /** Set by explicit reset / inactivity expiry — blocks the webhook's
   * "most recent WhatsApp case" fallback from resurrecting an
   * investigation the user deliberately moved past. Cleared by the next
   * real investigation. */
  reset?: boolean;
}

const context = new Map<string, Entry>();

function sweep(now: number): void {
  for (const [key, entry] of context) {
    if (entry.expiry <= now) context.delete(key);
  }
  while (context.size > MAX_SENDERS) {
    const oldest = context.keys().next();
    if (oldest.done) break;
    context.delete(oldest.value);
  }
}

function touch(sender: string): Entry {
  const now = Date.now();
  sweep(now);
  const existing = context.get(sender);
  const entry = existing ?? { expiry: now + TTL_MS, lastActive: now };
  entry.expiry = now + TTL_MS;
  entry.lastActive = now;
  context.set(sender, entry);
  return entry;
}

/**
 * Drop the sender's case reference when they have been silent for the
 * inactivity window. Called when a new message arrives, BEFORE any
 * follow-up resolution — an old investigation is never referenced
 * across an inactivity gap. Returns true when a stale reference was
 * cleared. Language preference is intentionally kept.
 */
export function expireIfInactive(sender: string, nowMs: number = Date.now()): boolean {
  const entry = context.get(sender);
  if (!entry) return false;
  if (nowMs - entry.lastActive > INACTIVITY_MS) {
    entry.reset = true;
    if (entry.token) {
      entry.token = undefined;
      return true;
    }
  }
  return false;
}

/**
 * Explicit session reset ("clear" / "reset" / "start over" /
 * "new chat"). Drops the case reference only — database cases,
 * evidence and reports stay, and the language preference stays.
 * Returns true when there was something to clear.
 */
export function clearContextFor(sender: string): boolean {
  const entry = context.get(sender);
  if (!entry) return false;
  const had = Boolean(entry.token);
  entry.token = undefined;
  entry.reset = true;
  entry.lastActive = Date.now();
  return had;
}

/** True when the sender explicitly reset (or went inactive past the
 * window) and has NOT run a new investigation since. While true, the
 * "latest WhatsApp case" fallback must not answer follow-ups. */
export function isContextCleared(sender: string): boolean {
  const entry = context.get(sender);
  if (!entry || entry.expiry <= Date.now()) return false;
  return entry.reset === true;
}

/** Associate the newest case with this sender (called after a scan). */
export function rememberCaseFor(
  sender: string,
  token: string,
  lang?: ResponseLang,
): void {
  const entry = touch(sender);
  entry.token = token;
  entry.reset = false; // a fresh investigation re-establishes follow-ups
  if (lang) entry.lang = lang;
}

/**
 * Remember the sender's language. "en" never clobbers a learned
 * non-English preference from ambiguous sources (URL-only scans, file
 * names detect "en" spuriously) — unless the message is substantial
 * English text, which is a genuine language switch, not detection
 * noise.
 */
export function rememberLangFor(
  sender: string,
  lang: ResponseLang,
  text?: string,
): void {
  const entry = touch(sender);
  if (entry.lang && entry.lang !== "en" && lang === "en") {
    if (text && isSubstantialEnglish(text)) entry.lang = lang;
    return; // ambiguous "en" keeps the learned language
  }
  entry.lang = lang;
}

/** Minimum distinct Latin words (URLs stripped) for a genuine English
 * message — short strings and bare links stay "ambiguous". */
function isSubstantialEnglish(text: string): boolean {
  const stripped = text
    .replace(/https?:\/\/\S+|www\.\S+/gi, " ")
    .replace(/\S+@\S+\.\S+/g, " ");
  return (stripped.toLowerCase().match(/[a-z']{2,}/g) ?? []).length >= 4;
}

export function lastCaseTokenFor(sender: string): string | undefined {
  const entry = context.get(sender);
  if (!entry) return undefined;
  if (entry.expiry <= Date.now()) {
    context.delete(sender);
    return undefined;
  }
  return entry.token;
}

export function langFor(sender: string): ResponseLang | undefined {
  const entry = context.get(sender);
  if (!entry || entry.expiry <= Date.now()) return undefined;
  return entry.lang;
}

/**
 * Language for THIS reply. A deliberate switch away from the remembered
 * language always wins; an ambiguous "en" detection (URLs, file names)
 * falls back to the sender's remembered language — but a substantial
 * English message IS a switch, so an English message after a Roman-Urdu
 * greeting is answered in English, never Roman Urdu.
 *
 * Mirror guard: a non-English detection caused by QUOTED/PASTED specimen
 * content must not switch the conversation either — "Is this a scam
 * \"apna OTP bhejo\"" stays an English conversation even after a Roman
 * Urdu greeting. The caller may pass a content-level detection here;
 * when it disagrees with the instruction-aware conversational detection,
 * the specimen — not the user — drove the call, so memory wins.
 */
export function resolveLang(
  sender: string,
  detected: ResponseLang,
  text?: string,
): ResponseLang {
  const remembered = langFor(sender);
  if (!remembered || remembered === detected) return detected;
  if (detected === "en") {
    if (text && isSubstantialEnglish(text)) return "en";
    return remembered;
  }
  if (text && detectConversationalLanguage(text) !== detected) {
    return remembered; // specimen-driven detection — keep the user's language
  }
  return detected;
}
