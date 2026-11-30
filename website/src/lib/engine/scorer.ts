// ── ScamTracer · Risk score & threat profile ───────────────────────
// Deterministic scoring: verdict decides the band, findings + severity
// + confidence position the score inside it. No randomness anywhere.
// Categories map findings onto the six fixed radar subjects.
//
// F11 · the bands are STRICTLY DISJOINT and monotonically ordered, so
// every 0-100 score maps to exactly one verdict band:
//   no_known_threat 4–22 · inconclusive 23–39 · suspicious 40–69 ·
//   likely_scam 70–89 · malicious 90–99

import type {
  Confidence, FileReport, Finding, InputType, Severity, ThreatCategory, Verdict,
} from "./types";
import { CATEGORY_SUBJECTS } from "./types";

const BANDS: Record<Verdict, [number, number]> = {
  malicious: [90, 99],
  likely_scam: [70, 89],
  suspicious: [40, 69],
  no_known_threat: [4, 22],
  inconclusive: [23, 39],
};

/** 0-100 risk score. Band from the verdict; bumps from finding weight. */
export function computeRiskScore(
  verdict: Verdict,
  severity: Severity,
  confidence: Confidence,
  findings: Finding[],
): number {
  const [lo, hi] = BANDS[verdict] ?? [23, 39];
  const span = hi - lo;

  const count = (s: Severity) => findings.filter((f) => f.severity === s).length;
  const critical = count("critical");
  const high = count("high");
  const medium = count("medium");

  let strength = 0;
  strength += Math.min(critical, 3) * 0.22;
  strength += Math.min(high, 3) * 0.12;
  strength += Math.min(medium, 3) * 0.04;
  strength += severity === "critical" ? 0.06 : severity === "high" ? 0.03 : 0;
  strength += confidence === "high" ? 0.22 : confidence === "medium" ? 0.12 : 0.04;
  strength = Math.max(0, Math.min(1, strength));

  const score = lo + Math.round(span * strength);
  return Math.max(0, Math.min(100, Math.min(hi, Math.max(lo, score))));
}

// ── Threat categories ──────────────────────────────────────────────

const SEV_POINTS: Record<Severity, number> = {
  critical: 34,
  high: 24,
  medium: 14,
  low: 7,
  info: 3,
};

const FEED_GROUPS = new Set([
  "phishtank", "openphish", "urlhaus", "spamhaus-dbl",
  "scamtracer-internal", "scamcallers", "malwarebazaar", "virustotal",
]);
const HASH_FEED_GROUPS = new Set(["malwarebazaar", "virustotal"]);

const DECEPTION_RE =
  /lookalike|homoglyph|punycode|extension|shortener|subdomain|hyphen|imitat/;
// spec: /urgent|immediately|act now|expire|suspend|final notice|within \d+ (hour|day|minute)/i
// extended with the noun forms the engine's own urgency-family findings use
// ("urgency", "suspension", "rushing") so the subject actually lights up
const URGENCY_RE =
  /urgent|urgency|immediate|act now|expir|suspend|suspension|rush|final notice|within \d+ (hour|day|minute)/;
const FINANCIAL_RE =
  /gift card|crypto|bitcoin|usdt|wire|transfer|bank detail|prize|lottery|refund|fee|payment|invoice|verify your payment/;
const IMPERSONATION_RE =
  /impersonat|pretend|claims? to be|spoof|official|support|bank|microsoft|apple|whatsapp|amazon|netflix|government|tax/;
const NETWORK_TYPES = new Set(["dns", "rdap", "ip_intel", "reputation"]);
const PAYLOAD_RE =
  /executable|extension|macro|obfuscat|embedded|base64|powershell|eicar|malware|trojan|script|ransom/;

function textOf(f: Finding): string {
  return `${f.title} ${f.observation} ${f.independenceGroup}`.toLowerCase();
}

function matches(subject: ThreatCategory["subject"], f: Finding, file?: FileReport): boolean {
  const text = textOf(f);
  switch (subject) {
    case "Deception":
      return (
        (f.type === "lexical" && DECEPTION_RE.test(text)) ||
        (f.type === "reputation" && FEED_GROUPS.has(f.independenceGroup))
      );
    case "Urgency":
      return f.type === "message_pattern" && URGENCY_RE.test(text);
    case "Financial Risk":
      return (
        (f.type === "message_pattern" || f.type === "content_pattern") &&
        FINANCIAL_RE.test(text)
      );
    case "Impersonation":
      return IMPERSONATION_RE.test(text);
    case "Network Reputation":
      return (
        NETWORK_TYPES.has(f.type) ||
        /young domain|non-resolving|does not resolve/.test(text)
      );
    case "Payload":
      return (
        f.type === "file_analysis" ||
        f.type === "hash_intel" ||
        (f.type === "reputation" && HASH_FEED_GROUPS.has(f.independenceGroup)) ||
        PAYLOAD_RE.test(text) ||
        (file?.engines.some((e) => e.status === "malicious") ?? false)
      );
  }
}

/** Six fixed subjects, always returned, each scored 0-100. */
export function computeCategories(
  findings: Finding[],
  inputType: InputType,
  file?: FileReport,
): ThreatCategory[] {
  const base: Record<ThreatCategory["subject"], number> = {
    Deception: 4,
    Urgency: 3,
    "Financial Risk": 3,
    Impersonation: 4,
    "Network Reputation": 5,
    Payload: inputType === "file" ? 6 : 4,
  };

  return CATEGORY_SUBJECTS.map((subject) => {
    let points = 0;
    let matched = false;
    for (const f of findings) {
      if (matches(subject, f, file)) {
        matched = true;
        points += SEV_POINTS[f.severity] ?? 3;
      }
    }
    const score = matched
      ? Math.min(100, points + base[subject])
      : Math.min(8, base[subject]);
    return { subject, score };
  });
}
