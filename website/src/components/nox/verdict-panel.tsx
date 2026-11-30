"use client";

import { useEffect, useRef, useState } from "react";
import Image from "next/image";
import { Button } from "@/components/ui/button";
import {
  DatabaseIcon,
  FileWarningIcon,
  ShieldCheckIcon,
  CopyIcon,
  FileTextIcon,
  RotateCcwIcon,
  ClockIcon,
  Loader2Icon,
  AlertTriangleIcon,
} from "lucide-react";
import type { ScanResult } from "@/lib/engine/types";
import { VERDICT_LABEL } from "@/lib/engine/types";
import { caseRef } from "@/lib/case-ref";
import {
  DB_STATUS_STYLE,
  INPUT_TYPE_META,
  SEVERITY_STYLE,
  VERDICT_STYLE,
} from "./kit";
import { RiskGauge } from "./risk-gauge";
import { ThreatRadar } from "./threat-radar";
import { ReportDialog } from "./report-dialog";
import { toast } from "@/hooks/use-toast";

function VerdictStamp({ result }: { result: ScanResult }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let ctx: { revert: () => void } | undefined;
    (async () => {
      const { gsap } = await import("gsap");
      ctx = gsap.context(() => {
        const tl = gsap.timeline();
        tl.fromTo(
          el,
          { autoAlpha: 0, scale: 2.7, rotate: -16 },
          {
            autoAlpha: 1,
            scale: 1,
            rotate: -5,
            duration: 0.42,
            ease: "power4.in",
          },
        )
          .to(el, {
            scale: 1.04,
            rotate: -4.6,
            duration: 0.09,
            ease: "power2.out",
            yoyo: true,
            repeat: 1,
          })
          .to(el, { rotate: -5, duration: 0.2 }, ">")
          .fromTo(
            "[data-stamp-flash]",
            { autoAlpha: 0.55 },
            { autoAlpha: 0, duration: 0.55, ease: "power2.out" },
            0.42,
          );
      }, el);
    })();
    return () => ctx?.revert();
  }, []);

  const style = VERDICT_STYLE[result.verdict];
  return (
    <div ref={ref} className="relative inline-block">
      <div
        data-stamp-flash
        aria-hidden
        className={`absolute -inset-8 rounded-2xl ${style.bg} opacity-0 blur-2xl`}
      />
      <div
        className={`stamp inline-block px-6 py-3 font-display text-[clamp(1.4rem,3.4vw,2.3rem)] font-extrabold uppercase leading-none ${style.text} ${style.glow}`}
      >
        {VERDICT_LABEL[result.verdict]}
      </div>
    </div>
  );
}

export function VerdictPanel({
  result,
  onReset,
}: {
  result: ScanResult;
  onReset: () => void;
}) {
  const [reportHtml, setReportHtml] = useState<string | null>(null);
  const [reportOpen, setReportOpen] = useState(false);
  const [reportLoading, setReportLoading] = useState(false);

  const style = VERDICT_STYLE[result.verdict];
  const hits = result.databases.filter((d) => d.status === "hit").length;
  const queried = result.databases.length;
  const findings = [...result.findings].sort(
    (a, b) =>
      ({ critical: 5, high: 4, medium: 3, low: 2, info: 1 })[b.severity] -
      ({ critical: 5, high: 4, medium: 3, low: 2, info: 1 })[a.severity],
  );
  const engineLabel = result.engineVersion?.replace("scamtracer-", "v").toUpperCase() ?? "v2";

  async function generateReport() {
    setReportLoading(true);
    try {
      const res = await fetch(`/api/report/${result.token}`);
      const data = (await res.json()) as { ok: boolean; html?: string };
      if (data.ok && data.html) {
        setReportHtml(data.html);
        setReportOpen(true);
      } else {
        throw new Error("no html");
      }
    } catch {
      toast({
        title: "Report generation failed",
        description: "The engine could not build this case file. Try again.",
        variant: "destructive",
      });
    } finally {
      setReportLoading(false);
    }
  }

  function copyVerdict() {
    const text = [
      `NOX · SCAMTRACER VERDICT — case ${caseRef(result.token)}`,
      `Verdict: ${VERDICT_LABEL[result.verdict]} (risk ${result.riskScore}/100)`,
      `Checked: ${result.inputPreview}`,
      ``,
      `Summary: ${result.summary}`,
      ...(result.whyBullets?.length ? [``,
        `Why:`,
        ...result.whyBullets.map((w) => `- ${w}`)] : []),
      ``,
      `What to do: ${result.recommendedAction}`,
      ...(result.guidance ? [``, `Reporting:`, result.guidance] : []),
      ``,
      `Databases queried: ${queried} (${hits} hit${hits === 1 ? "" : "s"})`,
      ...result.databases
        .filter((d) => d.status === "hit")
        .map((d) => `  - ${d.name}: ${d.detail ?? "listed"}`),
    ].join("\n");
    // F10 · clipboard access can fail (permissions, http, old browsers)
    // — surface it instead of failing silently.
    navigator.clipboard
      .writeText(text)
      .then(() =>
        toast({ title: "Verdict copied", description: "Case summary is on your clipboard." }),
      )
      .catch(() =>
        toast({
          title: "Copy failed",
          description: "Clipboard access was blocked — select the text manually instead.",
          variant: "destructive",
        }),
      );
  }

  return (
    <div className="mt-10">
      {/* ── verdict header ── */}
      <div className="card-hairline relative overflow-hidden rounded-2xl p-6 sm:p-8">
        <div
          aria-hidden
          className={`pointer-events-none absolute -right-20 -top-24 h-72 w-72 rounded-full ${style.bg} blur-3xl`}
        />
        <div className="relative flex flex-wrap items-start justify-between gap-6">
          <div className="min-w-0">
            <VerdictStamp result={result} />
            <div className="mt-5 flex flex-wrap items-center gap-x-5 gap-y-2 font-mono text-[11px] tracking-[0.12em] text-nox-500">
              <span>
                CASE{" "}
                <span className="text-glow-400">{caseRef(result.token)}</span>
              </span>
              <span className="text-nox-600">·</span>
              <span>{INPUT_TYPE_META[result.inputType].label}</span>
              <span className="text-nox-600">·</span>
              <span className="flex items-center gap-1.5">
                <ClockIcon className="size-3" aria-hidden />
                {(result.durationMs / 1000).toFixed(1)}s
              </span>
              <span className="text-nox-600">·</span>
              <span>{new Date(result.createdAt).toUTCString().slice(17, 25)} UTC</span>
            </div>
            <p className="mt-4 max-w-[62ch] text-[14.5px] leading-relaxed text-nox-300">
              <span className="font-mono text-[10.5px] tracking-[0.16em] text-nox-500">
                SUBMITTED ·{" "}
              </span>
              {result.inputPreview}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <Button
              onClick={generateReport}
              disabled={reportLoading}
              className="h-10 bg-glow-500 px-4 text-[13px] font-bold text-nox-950 hover:bg-glow-400"
            >
              {reportLoading ? (
                <Loader2Icon className="size-4 animate-spin" aria-hidden />
              ) : (
                <FileTextIcon className="size-4" aria-hidden />
              )}
              Case file report
            </Button>
            <Button
              variant="outline"
              onClick={copyVerdict}
              className="h-10 border-nox-600/70 bg-nox-800/50 px-4 text-[13px] text-nox-200 hover:bg-nox-700 hover:text-nox-100"
            >
              <CopyIcon className="size-4" aria-hidden />
              Copy verdict
            </Button>
            <Button
              variant="outline"
              onClick={onReset}
              className="h-10 border-nox-600/70 bg-nox-800/50 px-4 text-[13px] text-nox-200 hover:bg-nox-700 hover:text-nox-100"
            >
              <RotateCcwIcon className="size-4" aria-hidden />
              New scan
            </Button>
          </div>
        </div>
      </div>

      {/* ── metrics row ── */}
      <div className="mt-5 grid gap-5 lg:grid-cols-[auto_1fr_300px]">
        <div className="card-hairline flex flex-col items-center justify-center rounded-2xl px-8 py-6">
          <RiskGauge score={result.riskScore} verdict={result.verdict} size={210} />
        </div>

        <div className="card-hairline rounded-2xl p-6">
          <div className="flex items-center justify-between">
            <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
              THREAT PROFILE
            </p>
            <span className="font-mono text-[10px] tracking-[0.14em] text-nox-500">
              6 VECTORS · 0–100
            </span>
          </div>
          <ThreatRadar categories={result.categories} riskScore={result.riskScore} />
        </div>

        <div className="flex flex-col gap-5">
          <div className="card-hairline rounded-2xl p-5">
            <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
              INTEL CROSS-CHECK
            </p>
            <div className="mt-3 flex items-end gap-2">
              <span className="font-display text-[40px] font-extrabold leading-none text-nox-100 tabular-nums">
                {queried}
              </span>
              <span className="pb-1.5 font-mono text-[11px] text-nox-500">
                databases queried
              </span>
            </div>
            <div className="mt-3 flex items-center gap-2.5 rounded-lg border border-nox-700/60 bg-nox-850/60 px-3 py-2.5">
              {hits > 0 ? (
                <>
                  <DatabaseIcon className="size-4 shrink-0 text-verdict-malicious" aria-hidden />
                  <p className="text-[12.5px] leading-snug text-nox-300">
                    <span className="font-bold text-verdict-malicious">
                      {hits} database{hits === 1 ? "" : "s"} returned a HIT
                    </span>{" "}
                    — corroborated intel match.
                  </p>
                </>
              ) : (
                <>
                  <ShieldCheckIcon className="size-4 shrink-0 text-verdict-clean" aria-hidden />
                  <p className="text-[12.5px] leading-snug text-nox-300">
                    <span className="font-bold text-verdict-clean">No database hits.</span>{" "}
                    Clean across every queried feed.
                  </p>
                </>
              )}
            </div>
          </div>

          <div className="card-hairline grid grid-cols-2 gap-3 rounded-2xl p-5">
            {[
              { label: "SEVERITY", value: result.severity.toUpperCase() },
              { label: "CONFIDENCE", value: result.confidence.toUpperCase() },
              { label: "FINDINGS", value: String(result.findings.length) },
              { label: "ENGINE", value: engineLabel },
            ].map((m) => (
              <div key={m.label}>
                <p className="font-mono text-[9px] tracking-[0.2em] text-nox-500">{m.label}</p>
                <p
                  className={`mt-1.5 font-display text-[15px] font-bold tracking-wide ${
                    m.label === "SEVERITY"
                      ? SEVERITY_STYLE[result.severity].text
                      : "text-nox-100"
                  }`}
                >
                  {m.value}
                </p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ── Nox's verdict ── */}
      <div className="card-hairline mt-5 rounded-2xl p-6 sm:p-7">
        <div className="flex flex-col gap-6 sm:flex-row">
          <div className="flex sm:flex-col sm:items-center">
            <div className="relative size-[76px] shrink-0 overflow-hidden rounded-2xl border border-nox-600/70 shadow-[0_10px_32px_rgba(0,0,0,0.5)]">
              <Image
                src="/nox/nox-verdict.png"
                alt="Nox the detective cat delivering the verdict"
                fill
                sizes="76px"
                className="object-cover"
              />
            </div>
            <p className="mt-0 hidden text-center font-mono text-[9px] tracking-[0.2em] text-nox-500 sm:block sm:mt-2.5">
              NOX · VERDICT
            </p>
          </div>
          <div className="min-w-0 flex-1">
            <p className="text-[15px] leading-relaxed text-nox-200">{result.summary}</p>
            {result.whyBullets && result.whyBullets.length > 0 && (
              <div className="mt-4">
                <p className="font-mono text-[9.5px] font-semibold tracking-[0.2em] text-nox-500">
                  WHY
                </p>
                <ul className="mt-2 space-y-1.5">
                  {result.whyBullets.map((w, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-2.5 text-[14px] leading-relaxed text-nox-300"
                    >
                      <span className="mt-[8px] size-1.5 shrink-0 rounded-full bg-glow-500/80" aria-hidden />
                      {w}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="mt-5 flex items-start gap-3 rounded-xl border border-glow-500/25 bg-glow-500/8 px-4 py-3.5">
              <AlertTriangleIcon className="mt-0.5 size-4.5 shrink-0 text-glow-500" aria-hidden />
              <div>
                <p className="font-mono text-[9.5px] font-semibold tracking-[0.2em] text-glow-400">
                  WHAT TO DO NOW
                </p>
                <p className="mt-1 text-[14px] leading-relaxed text-nox-200">
                  {result.recommendedAction}
                </p>
              </div>
            </div>
            {result.awareness && (
              <p className="mt-3.5 text-[13px] italic leading-relaxed text-nox-400">
                {result.awareness}
              </p>
            )}
          </div>
        </div>
      </div>

      {/* ── reporting guidance (confirmed malicious only) ── */}
      {result.guidance && (
        <div className="card-hairline mt-5 rounded-2xl border-verdict-malicious/30 p-6 sm:p-7">
          <div className="flex items-center justify-between">
            <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-verdict-malicious">
              REPORTING &amp; PROTECTION — CONFIRMED
            </p>
            <span className="rounded border border-verdict-malicious/40 bg-verdict-malicious/10 px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-[0.12em] text-verdict-malicious">
              EVIDENCE-BACKED
            </span>
          </div>
          <p className="mt-4 whitespace-pre-line text-[14px] leading-relaxed text-nox-200">
            {result.guidance}
          </p>
        </div>
      )}

      {/* ── AI context read (only when the AI gate produced one) ── */}
      {result.aiAnalysis && (
        <div className="card-hairline mt-5 rounded-2xl p-6 sm:p-7">
          <div className="flex items-center justify-between">
            <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
              NOX&apos;S CONTEXT READ
            </p>
            <span className="rounded border border-cobalt-500/40 bg-cobalt-500/10 px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-[0.12em] text-cobalt-300">
              AI-GENERATED · NOT A TECHNICAL FINDING
            </span>
          </div>
          <p className="mt-4 text-[14px] leading-relaxed text-nox-300">
            {result.aiAnalysis.assessment}
          </p>
          {result.aiAnalysis.limitations.length > 0 && (
            <div className="mt-4 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-3.5">
              <p className="font-mono text-[9.5px] font-semibold tracking-[0.18em] text-nox-500">
                WHAT COULD NOT BE VERIFIED
              </p>
              <ul className="mt-2 space-y-1.5">
                {result.aiAnalysis.limitations.map((l, i) => (
                  <li
                    key={i}
                    className="flex items-start gap-2.5 text-[13px] leading-relaxed text-nox-400"
                  >
                    <span className="mt-[7px] size-1.5 shrink-0 rounded-full bg-nox-600" aria-hidden />
                    {l}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <p className="mt-3 font-mono text-[9.5px] tracking-[0.12em] text-nox-600">
            THE VERDICT, SCORE AND EVIDENCE ABOVE ARE DETERMINISTIC — THIS INTERPRETATION IS THE AI&apos;S, AND THE ENGINE NEVER LETS IT CHANGE THEM.
          </p>
        </div>
      )}

      {/* ── databases grid ── */}
      <div className="card-hairline mt-5 rounded-2xl p-6 sm:p-7">
        <div className="flex items-center justify-between">
          <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
            DATABASE CROSS-CHECK
          </p>
          <span className="font-mono text-[10px] tracking-[0.14em] text-nox-500">
            {queried} QUERIED · {hits} HIT{hits === 1 ? "" : "S"}
          </span>
        </div>
        <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
          {result.databases.map((db) => {
            const s = DB_STATUS_STYLE[db.status];
            return (
              <div
                key={db.slug}
                className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-3 transition ${
                  db.status === "hit"
                    ? "border-verdict-malicious/35 bg-verdict-malicious/6"
                    : "border-nox-700/60 bg-nox-850/50"
                }`}
              >
                <div className="flex min-w-0 items-center gap-3">
                  <span
                    className={`size-2 shrink-0 rounded-full ${s.dot} ${
                      db.status === "hit" ? "live-dot danger" : ""
                    }`}
                    aria-hidden
                  />
                  <div className="min-w-0">
                    <p className="truncate text-[13.5px] font-semibold text-nox-200">
                      {db.name}
                    </p>
                    <p className="truncate font-mono text-[10.5px] text-nox-500">
                      {db.detail ?? db.kind.toUpperCase()}
                      {db.records
                        ? ` · ${db.records.toLocaleString()} records`
                        : ""}
                    </p>
                  </div>
                </div>
                <div className="flex shrink-0 flex-col items-end gap-1">
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-[0.12em] ${s.bg} ${s.text}`}
                  >
                    {s.label}
                  </span>
                  <span className="font-mono text-[9.5px] text-nox-600 tabular-nums">
                    {db.latencyMs}ms
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* ── file report ── */}
      {result.file && (
        <div className="card-hairline mt-5 rounded-2xl p-6 sm:p-7">
          <p className="flex items-center gap-2.5 font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
            <FileWarningIcon className="size-4 text-glow-500" aria-hidden />
            FILE FORENSICS · {result.file.name}
          </p>
          <div className="mt-4 grid gap-4 md:grid-cols-[1fr_1.2fr]">
            <div className="rounded-xl border border-nox-700/60 bg-nox-850/50 p-4">
              <dl className="space-y-2.5 font-mono text-[11.5px]">
                <div className="flex justify-between gap-4">
                  <dt className="text-nox-500">SIZE</dt>
                  <dd className="text-nox-200">
                    {(result.file.size / 1024).toFixed(1)} KB
                  </dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-nox-500">MIME</dt>
                  <dd className="truncate text-nox-200">{result.file.mime || "unknown"}</dd>
                </div>
                {result.file.category && (
                  <div className="flex justify-between gap-4">
                    <dt className="text-nox-500">DETECTED AS</dt>
                    <dd className="text-verdict-malicious">{result.file.category}</dd>
                  </div>
                )}
              </dl>
              <div className="mt-3.5 rounded-lg bg-nox-950/80 p-3">
                <p className="font-mono text-[9px] tracking-[0.18em] text-nox-500">SHA-256</p>
                <button
                  type="button"
                  onClick={() => {
                    // F10 · graceful clipboard failure handling
                    navigator.clipboard
                      .writeText(result.file!.sha256)
                      .then(() => toast({ title: "Hash copied" }))
                      .catch(() =>
                        toast({
                          title: "Copy failed",
                          description: "Clipboard access was blocked — the hash is shown above.",
                          variant: "destructive",
                        }),
                      );
                  }}
                  className="mt-1 block w-full break-all text-left font-mono text-[10.5px] leading-relaxed text-glow-300 transition hover:text-glow-400"
                  title="Click to copy"
                >
                  {result.file.sha256}
                </button>
              </div>
            </div>
            <div className="space-y-2.5">
              {result.file.engines.map((e) => (
                <div
                  key={e.name}
                  className="flex items-center justify-between gap-3 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-3"
                >
                  <div className="min-w-0">
                    <p className="text-[13px] font-semibold text-nox-200">{e.name}</p>
                    <p className="truncate text-[11.5px] text-nox-500">{e.detail}</p>
                  </div>
                  <span
                    className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[9px] font-bold tracking-[0.12em] ${
                      e.status === "malicious"
                        ? "border-verdict-malicious/40 bg-verdict-malicious/12 text-verdict-malicious"
                        : e.status === "suspicious"
                          ? "border-verdict-suspicious/40 bg-verdict-suspicious/12 text-verdict-suspicious"
                          : "border-verdict-clean/30 bg-verdict-clean/10 text-verdict-clean"
                    }`}
                  >
                    {e.status.toUpperCase()}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ── evidence ── */}
      <div className="card-hairline mt-5 rounded-2xl p-6 sm:p-7">
        <div className="flex items-center justify-between">
          <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
            EVIDENCE LOCKER
          </p>
          <span className="font-mono text-[10px] tracking-[0.14em] text-nox-500">
            {findings.length} VERIFIED FINDING{findings.length === 1 ? "" : "S"} · AI NEVER
            CREATES THESE
          </span>
        </div>
        {findings.length === 0 ? (
          <p className="mt-5 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-5 text-center text-[13.5px] text-nox-400">
            No material findings were recorded for this artifact.
          </p>
        ) : (
          <ol className="mt-4 max-h-[26rem] space-y-2.5 overflow-y-auto pr-1">
            {findings.map((f, i) => {
              const s = SEVERITY_STYLE[f.severity];
              return (
                <li
                  key={f.id}
                  className="rounded-xl border border-nox-700/60 bg-nox-850/50 p-4 transition hover:border-nox-600/70 hover:bg-nox-850"
                >
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                    <span className={`size-2 shrink-0 rounded-full ${s.dot}`} aria-hidden />
                    <span className="font-mono text-[9.5px] text-nox-600">
                      EV-{String(i + 1).padStart(2, "0")}
                    </span>
                    <p className="min-w-0 flex-1 text-[13.5px] font-semibold text-nox-100">
                      {f.title}
                    </p>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-[0.12em] ${s.bg} ${s.text}`}
                    >
                      {f.severity.toUpperCase()}
                    </span>
                  </div>
                  <p className="mt-2 text-[13px] leading-relaxed text-nox-400">
                    {f.observation}
                  </p>
                  <p className="mt-2 font-mono text-[9.5px] tracking-[0.1em] text-nox-600">
                    SOURCE · {f.source.toUpperCase()} · CONF {f.confidence.toUpperCase()}
                  </p>
                </li>
              );
            })}
          </ol>
        )}
      </div>

      <ReportDialog
        open={reportOpen}
        onOpenChange={setReportOpen}
        html={reportHtml ?? ""}
        token={result.token}
      />
    </div>
  );
}
