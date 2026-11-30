// ── ScamTracer · Evidence correlation & verdict policy ─────────────
// Deterministic, versioned rules. Severity and confidence stay separate.
// Independent source groups count; syndicated signals never stack.
// v2: supports the "malicious" verdict (confirmed malware — EICAR,
// hash-feed hits, multi-engine detections). Text inputs without such
// confirmations behave exactly as before.

import type {
  Check, Confidence, Finding, Severity, Verdict,
} from "./types";
import { SEVERITY_ORDER } from "./types";

export interface CorrelateOptions {
  /** Confirmed malicious evidence (EICAR signature, hash-feed hit, multi-engine detection). */
  malicious?: boolean;
}

export interface Correlated {
  verdict: Verdict;
  severity: Severity;
  confidence: Confidence;
  liveChecksOk: number;
  liveChecksTotal: number;
}

const isLive = (c: Check) => c.status === "ok";
/** Checks that were actually applicable (not "not applicable / skipped"). */
const isApplicable = (c: Check) => c.status !== "not_checked";

export function correlate(
  findings: Finding[],
  checks: Check[],
  inputType: string,
  opts?: CorrelateOptions,
): Correlated {
  const live = checks.filter(isLive);
  const liveOk = live.length;
  const liveChecksTotal = checks.filter(isApplicable).length;

  const material = findings.filter(
    (f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.low,
  );
  const critical = material.filter((f) => f.severity === "critical");
  const high = material.filter((f) => f.severity === "high");
  const medium = material.filter((f) => f.severity === "medium");

  const groups = new Set(material.map((f) => f.independenceGroup));

  // confidence = breadth of independent evidence
  let confidence: Confidence = "low";
  if (groups.size >= 3) confidence = "high";
  else if (groups.size === 2) confidence = "medium";

  // ── malicious override: confirmed malware evidence ──
  if (opts?.malicious) {
    return {
      verdict: "malicious",
      severity: "critical",
      confidence: groups.size >= 2 ? "high" : "medium",
      liveChecksOk: liveOk,
      liveChecksTotal,
    };
  }

  // Phone & hash inputs without any material finding still have no
  // decisive feed or live evidence — stay honest.
  if ((inputType === "phone" || inputType === "hash") && material.length === 0) {
    return { verdict: "inconclusive", severity: "info", confidence: "low", liveChecksOk: 0, liveChecksTotal: 0 };
  }

  // ── verdict ladder ──
  let verdict: Verdict;
  let severity: Severity;

  const criticalGroups = new Set(critical.map((f) => f.independenceGroup));
  const highGroups = new Set(high.map((f) => f.independenceGroup));
  const mediumGroups = new Set(medium.map((f) => f.independenceGroup));

  if (
    critical.length >= 1 ||
    (high.length >= 2 && highGroups.size >= 2) ||
    (high.length >= 1 && medium.length >= 1 && highGroups.size + mediumGroups.size >= 3)
  ) {
    verdict = "likely_scam";
    severity = critical.length ? "critical" : "high";
  } else if (high.length >= 1 || mediumGroups.size >= 2 || medium.length >= 3) {
    verdict = "suspicious";
    severity = high.length ? "high" : "medium";
  } else if (liveChecksTotal > 0 && liveOk === 0 && medium.length === 0) {
    // every applicable live check failed and nothing heuristic fired — can't claim clean
    verdict = "inconclusive";
    severity = "info";
  } else if (medium.length === 1) {
    verdict = "suspicious";
    severity = "medium";
  } else if (liveChecksTotal > 0 && liveOk === 0) {
    // applicable checks all failed; only weak signals fired
    verdict = "inconclusive";
    severity = "info";
  } else {
    verdict = "no_known_threat";
    severity = "info";
  }

  // single-signal likely_scam → keep confidence capped
  if (verdict === "likely_scam" && criticalGroups.size + highGroups.size < 2) {
    confidence = confidence === "high" ? "medium" : confidence;
  }

  return { verdict, severity, confidence, liveChecksOk: liveOk, liveChecksTotal };
}

/** Which stages the UI checklist should stream, in order. */
export function planChecks(inputType: string): Check[] {
  const base: Check[] = [
    { name: "Input evaluation (deterministic parser)", status: "ok" },
  ];
  switch (inputType) {
    case "url":
    case "domain":
      return [
        ...base,
        { name: "URL & domain heuristics (40+ rules)", status: "ok" },
        { name: "Intel database cross-check (8 feeds)", status: "ok" },
        { name: "DNS records (Google DoH)", status: "ok" },
        { name: "Domain registration (RDAP)", status: "ok" },
        { name: "IP intelligence (ipwho.is)", status: "ok" },
        { name: "Evidence correlation", status: "ok" },
        { name: "Summary & recommendations", status: "ok" },
      ];
    case "ip":
      return [
        ...base,
        { name: "IP validation & classification", status: "ok" },
        { name: "IP intelligence (ipwho.is)", status: "ok" },
        { name: "Evidence correlation", status: "ok" },
        { name: "Summary & recommendations", status: "ok" },
      ];
    case "message":
      return [
        ...base,
        { name: "Indicator extraction (URLs · numbers · hashes)", status: "ok" },
        { name: "Scam-language analysis (9 pattern families)", status: "ok" },
        { name: "Intel database cross-check (8 feeds)", status: "ok" },
        { name: "Deep checks on extracted indicators", status: "ok" },
        { name: "Evidence correlation", status: "ok" },
        { name: "Summary & recommendations", status: "ok" },
      ];
    case "phone":
      return [
        ...base,
        { name: "Number normalisation & format checks", status: "ok" },
        { name: "Intel database cross-check (phone feeds)", status: "ok" },
        { name: "Evidence correlation", status: "ok" },
        { name: "Summary & recommendations", status: "ok" },
      ];
    case "hash":
      return [
        ...base,
        { name: "Hash format validation (SHA-256)", status: "ok" },
        { name: "Intel database cross-check (hash feeds)", status: "ok" },
        { name: "Evidence correlation", status: "ok" },
        { name: "Summary & recommendations", status: "ok" },
      ];
    case "file":
      return [
        ...base,
        { name: "File intake & magic-byte analysis", status: "ok" },
        { name: "SHA-256 fingerprint", status: "ok" },
        { name: "Static AV signature scan", status: "ok" },
        { name: "Intel database cross-check (hash feeds)", status: "ok" },
        { name: "Evidence correlation", status: "ok" },
        { name: "Summary & recommendations", status: "ok" },
      ];
    default:
      return [...base, { name: "Evidence correlation", status: "ok" }];
  }
}
