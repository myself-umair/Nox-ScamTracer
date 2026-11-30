// ── ScamTracer engine · shared types (FROZEN CONTRACT v2) ──────────
// One engine serves the web console and the WhatsApp bot.
// Frontend and API routes depend on these exact shapes.

export type InputType =
  | "url"
  | "domain"
  | "ip"
  | "phone"
  | "hash"
  | "message"
  | "file";

export type Verdict =
  | "malicious"
  | "likely_scam"
  | "suspicious"
  | "no_known_threat"
  | "inconclusive";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "low" | "medium" | "high";

export type CheckStatus =
  | "ok"
  | "unavailable"
  | "not_checked"
  | "error";

/** A single verified observation. AI never creates these. */
export interface Finding {
  id: string;
  type:
    | "reputation"
    | "dns"
    | "rdap"
    | "lexical"
    | "content_pattern"
    | "ip_intel"
    | "message_pattern"
    | "file_analysis"
    | "hash_intel";
  title: string;
  observation: string;
  source: string;
  severity: Severity;
  confidence: Confidence;
  independenceGroup: string;
  observedAt: string; // ISO-8601
}

export interface Indicator {
  type: InputType;
  value: string; // normalized
  display?: string;
}

export interface Check {
  name: string;
  status: CheckStatus;
  detail?: string;
  ms?: number;
}

/** One queried intelligence database (UI renders these as the multi-DB grid). */
export type DatabaseKind =
  | "url"
  | "domain"
  | "phone"
  | "file"
  | "network"
  | "message";

export type DatabaseStatus = "hit" | "clean" | "skipped" | "error";

export interface DatabaseCheck {
  slug: string; // unique key, e.g. "phishtank"
  name: string; // display name, e.g. "PhishTank"
  kind: DatabaseKind;
  status: DatabaseStatus;
  latencyMs: number;
  detail?: string;
  records?: number; // size of the feed
}

/** Radar-chart vector. The six subjects are fixed. */
export interface ThreatCategory {
  subject:
    | "Deception"
    | "Urgency"
    | "Financial Risk"
    | "Impersonation"
    | "Network Reputation"
    | "Payload";
  score: number; // 0–100
}

export interface FileEngineResult {
  name: string; // e.g. "VirusTotal", "ScamTracer Static AV"
  status: "malicious" | "suspicious" | "clean" | "unavailable";
  detail: string;
}

/** AI-generated interpretation attached to a case. Clearly labeled
 * downstream as an AI read — never a technical finding. The verdict,
 * score and evidence are always deterministic. */
export interface AiAnalysis {
  assessment: string;
  limitations: string[];
}

export interface FileReport {
  name: string;
  size: number;
  mime: string;
  sha256: string;
  category?: string | null; // detected family, e.g. "EICAR-Test-File"
  engines: FileEngineResult[];
}

export interface ScanResult {
  token: string;
  channel: "web" | "whatsapp";
  inputType: InputType;
  inputPreview: string;
  verdict: Verdict;
  severity: Severity;
  confidence: Confidence;
  riskScore: number; // 0–100
  summary: string; // plain-language verdict (non-technical reader)
  /** @deprecated v2.2 — theatrical persona one-liner, removed from the
   * result pipeline. Kept optional so old persisted rows still decode. */
  noxLine?: string;
  recommendedAction: string;
  /** Plain-language "why" bullets derived from verified findings. */
  whyBullets?: string[];
  /** Sparing awareness signature — low/moderate results only. */
  awareness?: string | null;
  /** Confirmed-malicious reporting guidance (deterministic). */
  guidance?: string | null;
  findings: Finding[];
  indicators: Indicator[];
  checks: Check[];
  databases: DatabaseCheck[];
  categories: ThreatCategory[];
  aiAnalysis?: AiAnalysis; // only when the AI context read ran
  file?: FileReport; // only when inputType === "file"
  durationMs: number;
  createdAt: string;
  engineVersion: string;
}

export interface EvaluationOutcome {
  status:
    | "accepted"
    | "needs_clarification"
    | "unsupported"
    | "rejected"
    | "too_large";
  inputType: InputType | null;
  indicators: Indicator[];
  reason: string;
  reasonCode: string;
  /** True when the submitted text exceeded the engine's input limit and
   * was analyzed only up to it (never silently — the case file carries
   * an explicit truncation finding + check entry). */
  truncated?: boolean;
  /** Original character count before truncation. */
  originalLength?: number;
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  malicious: "MALICIOUS",
  likely_scam: "LIKELY SCAM",
  suspicious: "SUSPICIOUS",
  no_known_threat: "NO KNOWN THREAT",
  inconclusive: "INCONCLUSIVE",
};

export const VERDICT_BLURB: Record<Verdict, string> = {
  malicious:
    "Active malicious content — malware signatures or multi-engine detections confirmed. Do not open, run, or forward it.",
  likely_scam:
    "Strong, corroborated evidence ties this to a known scam pattern. Do not interact with it.",
  suspicious:
    "Real warning signs are present, but the evidence is incomplete or mixed. Proceed with caution and verify.",
  no_known_threat:
    "Available checks found no known threat. This is not a guarantee of safety.",
  inconclusive:
    "There isn't enough reliable evidence to call this either way. Treat it with healthy suspicion until verified.",
};

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const CATEGORY_SUBJECTS: ThreatCategory["subject"][] = [
  "Deception",
  "Urgency",
  "Financial Risk",
  "Impersonation",
  "Network Reputation",
  "Payload",
];
