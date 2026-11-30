// ── ScamTracer · Follow-up answers from stored case data ────────────
// "Tell me more", "why is it suspicious", "full report" — these MUST
// retrieve the actual stored investigation and expand it, never rerun
// expensive AI/threat-intel checks, and never invent findings. Both
// builders here are fully deterministic over the persisted ScanResult.
//
// Language rule: structural labels follow the user's language; the
// technical evidence (finding titles, database details) stays in
// English as the engine recorded it — clearly the technical layer.

import type { ScanResult } from "./types";
import { VERDICT_LABEL } from "./types";
import { SHELL, type ResponseLang } from "./language";
import { caseRef } from "@/lib/case-ref";
import { riskTierOf } from "./recommendations";

const TIER_LABEL: Record<string, Record<ResponseLang, string>> = {
  low: { en: "low", ro: "kam (low)", ur: "کم (low)" },
  moderate: { en: "moderate", ro: "darmiyana (moderate)", ur: "درمیانہ (moderate)" },
  high: { en: "high", ro: "zyada (high)", ur: "زیادہ (high)" },
  critical: { en: "critical", ro: "bohat zyada (critical)", ur: "انتہائی (critical)" },
};

const L: Record<ResponseLang, Record<string, string>> = {
  en: {
    checked: "Checked",
    tier: "Risk tier",
    findings: "What was found",
    noFindings: "No material findings were recorded — the checks that ran found nothing suspicious.",
    intel: "Intelligence databases",
    noHits: "No database hits — heuristics only (this is not proof of safety).",
    notVerified: "What could not be verified",
    aiRead: "AI interpretation (clearly not a technical finding)",
    limits: "Limitations",
    action: "Recommended action",
    methodology: "Checks performed",
    reported: "Case",
  },
  ro: {
    checked: "Kya check hua",
    tier: "Risk level",
    findings: "Kya mila",
    noFindings: "Koi material finding nahi mili — jo checks chale unmein kuch suspicious nahi mila.",
    intel: "Intelligence databases",
    noHits: "Koi database hit nahi — sirf heuristics (yeh safety ki guarantee nahi).",
    notVerified: "Jo verify nahi ho saka",
    aiRead: "AI tashreeh (technical finding nahi)",
    limits: "Haddain",
    action: "Mashwara",
    methodology: "Chalaye gaye checks",
    reported: "Case",
  },
  ur: {
    checked: "کیا چیک ہوا",
    tier: "خطرے کی سطح",
    findings: "کیا ملا",
    noFindings: "کوئی اہم ثبوت نہیں ملا — جو معائنہ ہوئے ان میں کچھ مشکوک نہیں نکلا۔",
    intel: "انٹیلی جنس ڈیٹابیس",
    noHits: "کوئی ڈیٹابیس ہٹ نہیں — صرف ہیورسٹکس (یہ حفاظت کی ضمانت نہیں)۔",
    notVerified: "جو تصدیق نہیں ہو سکا",
    aiRead: "AI تشریح (ٹیکنیکل ثبوت نہیں)",
    limits: "حدود",
    action: "تجویز کردہ کارروائی",
    methodology: "ہونے والے معائنہ",
    reported: "کیس",
  },
};

function checkStatusLines(c: ScanResult): string[] {
  const out: string[] = [];
  for (const chk of c.checks) {
    if (chk.status === "not_checked" || chk.status === "error") {
      out.push(`• ${chk.name} — ${chk.status === "error" ? "failed/unavailable" : "not applicable"}${chk.detail ? ` (${chk.detail})` : ""}`);
    }
  }
  return out;
}

function dbLines(c: ScanResult): string[] {
  const hits = c.databases.filter((d) => d.status === "hit");
  if (hits.length === 0) return [];
  return hits.map((d) => `• ${d.name}: ${d.detail ?? "listed"}`);
}

/** "Tell me more" — an expanded explanation of the existing case. */
export function buildDetailsAnswer(c: ScanResult, lang: ResponseLang): string {
  const t = L[lang];
  const shell = SHELL[lang];
  const tier = riskTierOf(c.riskScore);
  const lines: string[] = [
    `NOX · ${t.reported} ${caseRef(c.token)}`,
    `${shell.verdict}: ${VERDICT_LABEL[c.verdict]} · ${shell.risk}: ${c.riskScore}/100 (${t.tier}: ${TIER_LABEL[tier][lang]})`,
    `${t.checked}: ${c.inputType} — ${c.inputPreview}`,
    "",
    c.summary,
  ];

  if (c.whyBullets?.length) {
    lines.push("", `${t.findings}:`);
    for (const w of c.whyBullets) lines.push(`• ${w}`);
  } else {
    lines.push("", t.noFindings);
  }

  const hits = dbLines(c);
  lines.push("", `${t.intel}: ${hits.length ? "" : t.noHits}`);
  for (const h of hits) lines.push(h);

  const unchecked = checkStatusLines(c);
  if (unchecked.length) {
    lines.push("", `${t.notVerified}:`);
    for (const u of unchecked) lines.push(u);
  }

  if (c.aiAnalysis) {
    lines.push("", `${t.aiRead}: ${c.aiAnalysis.assessment}`);
    if (c.aiAnalysis.limitations.length) {
      lines.push(`${t.limits}: ${c.aiAnalysis.limitations.join("; ")}`);
    }
  }

  lines.push("", `${t.action}: ${c.recommendedAction}`);
  if (c.awareness) lines.push("", c.awareness);
  if (c.guidance) lines.push("", c.guidance);
  return lines.join("\n");
}

/** "Full report" — the complete stored analysis, chat-readable. */
export function buildFullReportText(c: ScanResult, lang: ResponseLang): string {
  const t = L[lang];
  const shell = SHELL[lang];
  const tier = riskTierOf(c.riskScore);
  const created = new Date(c.createdAt).toISOString().slice(0, 16).replace("T", " ");

  const lines: string[] = [
    `NOX · ${shell.complete}`,
    "━━━━━━━━━━━━━━━━━━",
    `${t.reported}: ${caseRef(c.token)}`,
    `Date (UTC): ${created}`,
    `Engine: ${c.engineVersion}`,
    "",
    `${shell.verdict}: ${VERDICT_LABEL[c.verdict]}`,
    `${shell.risk}: ${c.riskScore}/100 — ${t.tier}: ${TIER_LABEL[tier][lang]}`,
    `Severity: ${c.severity.toUpperCase()} · Confidence: ${c.confidence.toUpperCase()}`,
    `${t.checked}: ${c.inputType} — ${c.inputPreview}`,
    "",
    "— Summary —",
    c.summary,
  ];

  if (c.whyBullets?.length) {
    lines.push("", `— ${t.findings} —`);
    for (const w of c.whyBullets) lines.push(`• ${w}`);
  } else {
    lines.push("", `— ${t.findings} —`, t.noFindings);
  }

  // full evidence ledger (verified observations, technical English)
  if (c.findings.length) {
    lines.push("", "— Evidence (technical) —");
    for (const f of c.findings.slice(0, 12)) {
      lines.push(`• [${f.severity.toUpperCase()}] ${f.title} — ${f.observation}`);
    }
    if (c.findings.length > 12) lines.push(`• … and ${c.findings.length - 12} more in the case file`);
  }

  lines.push("", `— ${t.intel} —`);
  const hits = dbLines(c);
  if (hits.length) {
    for (const h of hits) lines.push(h);
    lines.push(`(${c.databases.length} databases queried)`);
  } else {
    lines.push(t.noHits);
  }

  const threat = c.categories
    .filter((cat) => cat.score >= 25)
    .map((cat) => `${cat.subject} ${cat.score}/100`);
  if (threat.length) lines.push("", `— Threat profile —`, threat.join(" · "));

  const unchecked = checkStatusLines(c);
  if (unchecked.length) {
    lines.push("", `— ${t.notVerified} —`);
    for (const u of unchecked) lines.push(u);
  }

  if (c.aiAnalysis) {
    lines.push("", `— ${t.aiRead} —`, c.aiAnalysis.assessment);
    if (c.aiAnalysis.limitations.length) {
      lines.push(`${t.limits}: ${c.aiAnalysis.limitations.join("; ")}`);
    }
  }

  lines.push("", `— ${t.action} —`, c.recommendedAction);
  if (c.guidance) lines.push("", "— Reporting —", c.guidance);
  if (c.awareness) lines.push("", c.awareness);
  return lines.join("\n");
}
