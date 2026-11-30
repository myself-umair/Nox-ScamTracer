// ── ScamTracer · Case finalization (shared orchestration tail) ─────
// Both pipelines (text investigation + file investigation) end here:
// AI narration (grounded, tier-constrained, language-enforced, with a
// deterministic fallback), risk score already computed, check-plan
// merge, ScanResult assembly and persistence.

import { nanoid } from "nanoid";
import { db } from "@/lib/db";
import type {
  AiAnalysis,
  Check, Confidence, DatabaseCheck, FileReport, Finding, Indicator,
  InputType, ScanResult, Severity, ThreatCategory, Verdict,
} from "./types";
import { planChecks } from "./correlation";
import { writeNoxVoice } from "./nox-voice";
import { detectLanguage, type ResponseLang } from "./language";
import { ENGINE_VERSION } from "./version";

export interface FinalizeInput {
  channel: "web" | "whatsapp";
  inputType: InputType;
  inputPreview: string;
  verdict: Verdict;
  severity: Severity;
  confidence: Confidence;
  riskScore: number;
  categories: ThreatCategory[];
  findings: Finding[];
  indicators: Indicator[];
  checks: Check[];
  databases: DatabaseCheck[];
  aiAnalysis?: AiAnalysis;
  file?: FileReport;
  /** Set when the submitted text exceeded the engine's input limit:
   * the case file then carries an explicit, visible truncation record
   * instead of pretending the full text was analyzed. */
  inputTruncated?: { originalLength: number; analyzedLength: number };
  t0: number;
  /**
   * Response language override (detected from the chat text by the
   * caller when it has conversation context). When omitted, the
   * language is detected from the submitted content itself.
   */
  lang?: ResponseLang;
}

/** Narrate, assemble the case file, persist it, return the result. */
export async function finalizeCase(input: FinalizeInput): Promise<ScanResult> {
  const {
    channel, inputType, inputPreview, verdict, severity, confidence,
    riskScore, categories, findings, indicators, checks, databases,
    aiAnalysis, file, t0,
  } = input;

  // input-coverage honesty: when the text was clipped, record it as a
  // verifiable finding + check entry so EVERY surface (web evidence,
  // WhatsApp verdict, follow-ups, PDF) shows what was and wasn't read
  if (input.inputTruncated) {
    const { originalLength, analyzedLength } = input.inputTruncated;
    findings.push({
      id: `f-trunc-${Date.now().toString(36)}`,
      type: "lexical",
      title: "Input truncated for analysis",
      observation:
        `Only the first ${analyzedLength.toLocaleString()} of ${originalLength.toLocaleString()} submitted characters were analyzed (the engine's 4,000-character input limit). Evidence below covers the analyzed portion only.`,
      source: "ScamTracer engine",
      severity: "info",
      confidence: "high",
      independenceGroup: "input-truncated",
      observedAt: new Date().toISOString(),
    });
    checks.push({
      name: "Input coverage",
      status: "error",
      detail: `input truncated — analyzed ${analyzedLength.toLocaleString()} of ${originalLength.toLocaleString()} characters`,
    });
  }

  const token = nanoid(14);
  // language: caller override (chat context) → detected from content
  const lang: ResponseLang = input.lang ?? detectLanguage(inputPreview || "");

  const voice = await writeNoxVoice({
    verdict,
    inputType,
    inputPreview,
    findings,
    riskScore,
    databases,
    file: file ? { name: file.name, size: file.size, engines: file.engines } : null,
    token,
    lang,
  });

  const durationMs = Date.now() - t0;

  // merge: plan names keep order, real results override placeholders
  const plan = planChecks(inputType);
  const mergedChecks: Check[] = plan.map(
    (p) => checks.find((c) => c.name === p.name) ?? p,
  );
  for (const c of checks) {
    if (!mergedChecks.some((m) => m.name === c.name)) mergedChecks.push(c);
  }

  const result: ScanResult = {
    token,
    channel,
    inputType,
    inputPreview,
    verdict,
    severity,
    confidence,
    riskScore,
    summary: voice.summary,
    recommendedAction: voice.recommendedAction,
    whyBullets: voice.why,
    awareness: voice.awareness,
    guidance: voice.guidance,
    findings,
    indicators,
    checks: mergedChecks,
    databases,
    categories,
    ...(aiAnalysis ? { aiAnalysis } : {}),
    ...(file ? { file } : {}),
    durationMs,
    createdAt: new Date().toISOString(),
    engineVersion: ENGINE_VERSION,
  };

  try {
    await db.scanCase.create({
      data: {
        token,
        channel,
        inputType,
        inputPreview,
        verdict,
        severity,
        confidence,
        summary: voice.summary,
        // legacy column retained for schema stability; theatrical
        // persona lines are no longer produced (v2.2)
        noxLine: "",
        recommendedAction: voice.recommendedAction,
        findingsJson: JSON.stringify(findings),
        indicatorsJson: JSON.stringify(indicators),
        checksJson: JSON.stringify(mergedChecks),
        riskScore,
        categoriesJson: JSON.stringify(categories),
        databasesJson: JSON.stringify(databases),
        aiJson: aiAnalysis ? JSON.stringify(aiAnalysis) : null,
        fileJson: file ? JSON.stringify(file) : null,
        engineVersion: ENGINE_VERSION,
        durationMs,
      },
    });
  } catch (e) {
    console.error("[scamtracer] persist failed", e);
  }

  return result;
}
