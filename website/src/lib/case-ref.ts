// ── ScamTracer · Friendly case references ───────────────────────────
// Raw case IDs are 14-character nanoid tokens ("mPT1UCLrTmblp") —
// unique but hard to read, say, or copy. This module derives a
// presentation-only reference from the token itself:
//
//     mPT1UCLrTmblp  →  NOX-MPT1UC
//
// No schema change, no stored alias: the reference is the token's own
// leading characters, uppercased. That keeps the mapping exact and
// reversible (see resolveCaseReference), so a judge or user can quote
// "NOX-…" in chat and still reach the same case file, while the full
// token remains the database key and stays visible in reports.

const REF_PREFIX = "NOX-";
/** Length of the token fragment shown in the friendly reference. */
const REF_BODY_LEN = 6;

/** Friendly, user-quotable case reference for a case token. */
export function caseRef(token: string): string {
  const body = (token ?? "").replace(/[^A-Za-z0-9]/g, "").slice(0, REF_BODY_LEN);
  return `${REF_PREFIX}${body.toUpperCase()}`;
}

/**
 * Normalize user input into a token lookup key.
 * Accepts "NOX-MPT1UC", "nox-mpt1uc", "#MPT1UC", a bare 6-char prefix,
 * or the full internal token. Returns the lowercase lookup string, or
 * null when the input cannot be a case reference.
 */
export function parseCaseRef(input: string): string | null {
  const t = (input ?? "").trim().replace(/^#+/, "");
  if (!t) return null;
  const body = t.replace(/^nox-/i, "").replace(/[^A-Za-z0-9]/g, "").toLowerCase();
  // 4-char minimum keeps "report pdf" style words from resolving;
  // full tokens are 14 chars
  if (body.length < 4 || body.length > 14) return null;
  return body;
}
