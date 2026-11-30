// ── ScamTracer · engine version stamp ──────────────────────────────
// Single source of truth, imported by the orchestrator, the case
// finalizer and the report template.
//
// 2.0 — original pipeline (evaluate → heuristics → live checks →
//       intel DBs → VirusTotal → correlate → score → narrate → persist)
// 2.1 — AI intake gate for indicator-less messages (relevance filter),
//       AI context read attached as clearly-labeled analysis, verdict
//       ladder fix (not-applicable checks no longer force INCONCLUSIVE),
//       provider abstraction (GLM / Gemini / none), account-"locked"
//       suspension pattern.

export const ENGINE_VERSION = "scamtracer-2.1";
