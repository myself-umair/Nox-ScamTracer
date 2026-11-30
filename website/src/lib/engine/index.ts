// ── ScamTracer · Engine orchestrator (v2) ──────────────────────────
// evaluate → extract → heuristics → live checks → intel databases →
// VirusTotal → correlate → score → narrate → persist.
// Files take a parallel pipeline (file-analysis.ts) that shares the
// same finalization tail (finalize.ts).

import { db } from "@/lib/db";
import { parseCaseRef } from "@/lib/case-ref";
import type {
  AiAnalysis,
  Check, DatabaseCheck, FileReport, Finding, Indicator, InputType,
  ScanResult, Severity, ThreatCategory, Verdict,
} from "./types";
import type { ScanExit } from "./exit";
import { evaluateInput, truncateForAnalysis } from "./input-evaluation";
import { gateMessage } from "./message-gate";
import {
  analyzeHash, analyzeMessageText, analyzePhone, analyzeUrlOrDomain,
} from "./heuristics";
import { runLiveChecksForIndicator } from "./live-checks";
import { correlate } from "./correlation";
import { computeCategories, computeRiskScore } from "./scorer";
import { checkIntelDatabases } from "./feeds";
import { vtCheckFileHash, vtCheckUrl } from "./virustotal";
import { ensureIntelSeeded } from "./seed";
import { finalizeCase } from "./finalize";
import { runFileInvestigation } from "./file-analysis";
import { detectLanguage, type ResponseLang } from "./language";
import { buildVoicePlan } from "./recommendations";
import { ENGINE_VERSION } from "./version";

export { ENGINE_VERSION };
export { runFileInvestigation };
export type { ScanExit };

// live network checks surface in the multi-DB grid under these slugs
const LIVE_DB_MAP: Record<string, { slug: string; name: string; kind: DatabaseCheck["kind"] }> = {
  "DNS records (Google DoH)": { slug: "dns-doh", name: "Google DNS (DoH)", kind: "network" },
  "Domain registration (RDAP)": { slug: "rdap", name: "RDAP Registry", kind: "domain" },
  "IP intelligence (ipwho.is)": { slug: "ipwhois", name: "ipwho.is", kind: "network" },
};

function liveChecksToDatabases(checks: Check[]): DatabaseCheck[] {
  // one entry per slug (a message with two links runs DNS twice — the
  // grid still shows Google DNS once, keeping the best observed status)
  const RANK: Record<DatabaseCheck["status"], number> = {
    hit: 4, clean: 3, error: 2, skipped: 1,
  };
  const bySlug = new Map<string, DatabaseCheck>();
  for (const c of checks) {
    const meta = LIVE_DB_MAP[c.name];
    if (!meta) continue;
    const status: DatabaseCheck["status"] =
      c.status === "ok" ? "clean" : c.status === "not_checked" ? "skipped" : "error";
    const entry: DatabaseCheck = {
      slug: meta.slug,
      name: meta.name,
      kind: meta.kind,
      status,
      latencyMs: c.ms ?? 0,
      detail: c.detail,
    };
    const existing = bySlug.get(meta.slug);
    if (!existing || RANK[status] > RANK[existing.status]) {
      bySlug.set(meta.slug, entry);
    }
  }
  return [...bySlug.values()];
}

/** Merge a second lookup of the same feed into one grid entry (hit wins). */
function mergeDatabaseChecks(target: DatabaseCheck, incoming: DatabaseCheck): void {
  if (target.status !== "hit" && incoming.status === "hit") {
    target.status = "hit";
    target.detail = incoming.detail ?? target.detail;
  } else if (target.detail && incoming.detail && target.detail !== incoming.detail) {
    target.detail = `${target.detail}; ${incoming.detail}`.slice(0, 240);
  } else {
    target.detail = target.detail ?? incoming.detail;
  }
  target.latencyMs = Math.max(target.latencyMs, incoming.latencyMs);
  target.records = target.records ?? incoming.records;
}

export async function runInvestigation(
  rawInput: string,
  channel: "web" | "whatsapp" = "web",
  lang?: ResponseLang,
): Promise<ScanExit> {
  const t0 = Date.now();

  try {
    await ensureIntelSeeded();
  } catch (e) {
    console.error("[scamtracer] intel seed failed (continuing)", e);
  }

  // 1 · deterministic intake — oversized text is TRUNCATED here (never
  // silently: the case file below carries an explicit truncation
  // finding + check entry), so a long pasted notification is analyzed
  // instead of bounced with an unrelated refusal
  const evaluation = evaluateInput(rawInput);
  if (evaluation.status !== "accepted") {
    return {
      ok: false,
      status: evaluation.status,
      message: evaluation.reason,
    };
  }

  // the exact same clipped text evaluateInput classified — every
  // heuristic, extraction and the preview below stay consistent with it
  const analyzed = truncateForAnalysis(rawInput);
  const text = analyzed.text;
  const inputTruncated = analyzed.truncated
    ? { originalLength: analyzed.originalLength, analyzedLength: text.length }
    : undefined;

  const inputType = evaluation.inputType as InputType;
  const indicators = evaluation.indicators;

  // 1b · AI intake gate — indicator-less plain texts are the ambiguous
  // class (scam script vs casual chat vs homework). One cheap, cached
  // call decides investigate vs decline, and — when investigating —
  // attaches Nox's clearly-labeled context read to the case file.
  // On any AI failure the gate opens and the engine proceeds as before.
  // The gate's explanation follows the response language (conversation
  // context when provided, otherwise the submitted content) so an
  // English conversation never receives a Roman-Urdu interpretation.
  const responseLang: ResponseLang = lang ?? detectLanguage(text);
  let aiAnalysis: AiAnalysis | undefined;
  if (evaluation.reasonCode === "MESSAGE_TEXT_ONLY") {
    const provisional = inputType === "message"
      ? analyzeMessageText(text).filter((f) => f.severity !== "info")
      : [];
    const gate = await gateMessage(text, provisional, responseLang);
    if (gate.action === "reject") {
      return {
        ok: false,
        status: "rejected",
        message:
          gate.reason ??
          "That doesn't look like something Nox can investigate. Send a suspicious link, message, phone number or file.",
      };
    }
    if (gate.assessment || (gate.limitations && gate.limitations.length > 0)) {
      aiAnalysis = {
        assessment: gate.assessment ?? "",
        limitations: gate.limitations ?? [],
      };
    }
  }

  // 2 · heuristics on the primary input
  const findings: Finding[] = [];
  const checks: Check[] = [];

  const primary = indicators[0];

  if (inputType === "message") {
    findings.push(...analyzeMessageText(text));
  }

  const netIndicators = indicators.filter((i) =>
    ["url", "domain", "ip"].includes(i.type),
  );
  for (const ind of netIndicators.slice(0, 4)) {
    findings.push(...analyzeUrlOrDomain(ind, indicators));
  }
  if (inputType === "phone" && primary?.type === "phone") {
    findings.push(...analyzePhone(primary.value));
  }
  if (inputType === "hash" && primary?.type === "hash") {
    findings.push(...analyzeHash());
  }

  // 3 · live network intelligence (parallel per indicator, bounded)
  const live = await Promise.all(
    netIndicators.slice(0, 2).map((ind) =>
      runLiveChecksForIndicator(ind.type, ind.value),
    ),
  );
  for (const r of live) {
    findings.push(...r.findings);
    checks.push(...r.checks);
  }

  if (inputType === "message" && netIndicators.length === 0) {
    checks.push({
      name: "Live network checks", status: "not_checked",
      detail: "no links or domains found in message",
    });
  }

  // 4 · intel database cross-check for every extracted indicator
  const intel = await checkIntelDatabases(indicators);
  const primaryHash = inputType === "hash"
    ? indicators.find((i) => i.type === "hash")
    : undefined;

  // when vtCheckFileHash runs below, drop the mirror's duplicate entry
  findings.push(
    ...intel.findings.filter(
      (f) => !(primaryHash && f.independenceGroup === "virustotal"),
    ),
  );

  const databases: DatabaseCheck[] = primaryHash
    ? intel.databases.filter((d) => d.slug !== "virustotal")
    : [...intel.databases];

  // 5 · VirusTotal on the primary url/domain (and on a bare hash)
  const primaryNet = indicators.find((i) => i.type === "url" || i.type === "domain");
  if (primaryNet) {
    const vt = await vtCheckUrl(primaryNet.value);
    // a message that also carried a hash already produced a VirusTotal
    // grid entry (hash mirror) — merge so each feed appears exactly once
    const existingVt = databases.find((d) => d.slug === "virustotal");
    if (existingVt) mergeDatabaseChecks(existingVt, vt.database);
    else databases.push(vt.database);
    if (vt.finding) findings.push(vt.finding);
  }
  if (primaryHash) {
    const vt = await vtCheckFileHash(primaryHash.value);
    databases.push(vt.database);
    if (vt.finding) findings.push(vt.finding);
  }

  // live checks also render as databases in the grid
  databases.push(...liveChecksToDatabases(checks));

  // 6 · deterministic correlation (a confirmed hash-feed hit on a bare
  //     hash input is malware, not merely "likely" — same rule the file
  //     pipeline applies to EICAR / hash hits)
  const hashFeedHit = primaryHash
    ? findings.some(
        (f) =>
          f.independenceGroup === "malwarebazaar" || f.independenceGroup === "virustotal",
      )
    : false;
  const corr = correlate(
    findings, checks, inputType, hashFeedHit ? { malicious: true } : undefined,
  );

  // 7 · risk score + threat profile + preview (preview reflects the
  // analyzed portion — never claim more was checked than was)
  const riskScore = computeRiskScore(corr.verdict, corr.severity, corr.confidence, findings);
  const categories = computeCategories(findings, inputType);
  const inputPreview = makePreview(text, inputType);

  // 8 · narrate + persist (shared tail with the file pipeline)
  const result = await finalizeCase({
    channel,
    inputType,
    inputPreview,
    verdict: corr.verdict,
    severity: corr.severity,
    confidence: corr.confidence,
    riskScore,
    categories,
    findings,
    indicators,
    checks,
    databases,
    aiAnalysis,
    ...(inputTruncated ? { inputTruncated } : {}),
    // chat context wins over content-based detection when provided
    ...(lang ? { lang } : { lang: responseLang }),
    t0,
  });

  return { ok: true, case: result };
}

export async function getCase(token: string): Promise<ScanResult | null> {
  const row = await db.scanCase.findUnique({ where: { token } });
  if (!row) return null;
  return rowToResult(row);
}

/**
 * Resolve a case by what a user can actually quote: the full internal
 * token, a friendly NOX-… reference, or the bare token prefix. Exact
 * match first; the friendly reference then resolves through a cleaned-
 * prefix comparison that must be UNIQUE — an ambiguous or missing
 * reference resolves to nothing rather than a guess (the full ID is
 * always printed in the report).
 */
export async function resolveCaseReference(raw: string): Promise<ScanResult | null> {
  if (!raw) return null;
  const exact = await db.scanCase.findUnique({ where: { token: raw } }).catch(() => null);
  if (exact) return rowToResult(exact);
  const prefix = parseCaseRef(raw);
  if (!prefix) return null;
  // The friendly reference is the token's leading characters with
  // punctuation stripped — but nanoid tokens may THEMSELVES contain
  // '-'/'_' ("9-zx9kQO…"), so raw-token startsWith is not enough.
  // The first reference character narrows the SQL scan; the exact
  // cleaned-prefix match is verified in code.
  const candidates = await db.scanCase.findMany({
    where: { token: { startsWith: prefix.charAt(0) } },
    take: 500,
    orderBy: { createdAt: "desc" },
    select: { token: true },
  });
  const matches = candidates.filter((r) =>
    r.token.replace(/[^a-z0-9]/gi, "").toLowerCase().startsWith(prefix),
  );
  if (matches.length !== 1) return null;
  const row = await db.scanCase.findUnique({ where: { token: matches[0].token } });
  return row ? rowToResult(row) : null;
}

function safeParse<T>(json: string | null | undefined, fallback: T): T {
  if (!json) return fallback;
  try {
    return JSON.parse(json) as T;
  } catch {
    return fallback;
  }
}

/**
 * Delete a stored case by its exact token (F09 · data retention).
 * Returns true when a row was actually removed. Cases referenced by an
 * active sender session keep working — the session simply answers
 * "case not found" on the next follow-up, which is the honest answer.
 */
export async function deleteCase(token: string): Promise<boolean> {
  try {
    const removed = await db.scanCase.deleteMany({ where: { token } });
    return removed.count > 0;
  } catch (e) {
    console.error("[engine] deleteCase failed", e);
    return false;
  }
}

/**
 * Retention sweep (F09): delete finished cases older than `days`.
 * Returns the number of removed rows. Deterministic engine data only —
 * threat-feed intel and seeds are untouched.
 */
export async function pruneOldCases(days: number): Promise<number> {
  const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
  try {
    const removed = await db.scanCase.deleteMany({
      where: { createdAt: { lt: cutoff } },
    });
    return removed.count;
  } catch (e) {
    console.error("[engine] pruneOldCases failed", e);
    return 0;
  }
}

export function rowToResult(row: {
  token: string; channel: string; inputType: string; inputPreview: string;
  verdict: string; severity: string; confidence: string; summary: string;
  noxLine: string; recommendedAction: string; findingsJson: string;
  indicatorsJson: string; checksJson: string; engineVersion: string;
  durationMs: number; createdAt: Date;
  riskScore?: number; categoriesJson?: string;
  databasesJson?: string; aiJson?: string | null; fileJson?: string | null;
}): ScanResult {
  const databases = safeParse<DatabaseCheck[]>(row.databasesJson, []);
  const categories = safeParse<ThreatCategory[]>(row.categoriesJson, []);
  const file = safeParse<FileReport | null>(row.fileJson, null);
  const aiAnalysis = safeParse<AiAnalysis | null>(row.aiJson ?? null, null);

  const result: ScanResult = {
    token: row.token,
    channel: row.channel === "whatsapp" ? "whatsapp" : "web",
    inputType: row.inputType as InputType,
    inputPreview: row.inputPreview,
    verdict: row.verdict as Verdict,
    severity: row.severity as Severity,
    confidence: row.confidence as ScanResult["confidence"],
    summary: row.summary,
    noxLine: row.noxLine || undefined,
    recommendedAction: row.recommendedAction,
    findings: safeParse<Finding[]>(row.findingsJson, []),
    indicators: safeParse<Indicator[]>(row.indicatorsJson, []),
    checks: safeParse<Check[]>(row.checksJson, []),
    databases,
    categories,
    riskScore: row.riskScore ?? 0,
    ...(aiAnalysis ? { aiAnalysis } : {}),
    ...(file ? { file } : {}),
    durationMs: row.durationMs,
    createdAt: row.createdAt.toISOString(),
    engineVersion: row.engineVersion,
  };

  // whyBullets / awareness / reporting guidance are derived, not stored —
  // recompute deterministically so old rows render identically to new ones.
  // The plan language follows the case's ACTUAL response language — the
  // stored summary was written in it — never the specimen's language: a
  // case answered in English must not re-render its derived bullets in
  // Roman Urdu just because the investigated content was Roman Urdu.
  const plan = buildVoicePlan(
    result,
    detectLanguage(result.summary || result.inputPreview || ""),
  );
  result.whyBullets = plan.why;
  result.awareness = plan.awareness;
  result.guidance = plan.guidance;
  return result;
}

function makePreview(raw: string, inputType: InputType): string {
  const t = raw.trim().replace(/\s+/g, " ");
  if (inputType === "message") {
    return t.length > 140 ? `${t.slice(0, 137)}…` : t;
  }
  return t.length > 64 ? `${t.slice(0, 30)}…${t.slice(-28)}` : t;
}
