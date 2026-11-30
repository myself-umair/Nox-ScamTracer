// ── ScamTracer · Case-file PDF report (real, downloadable) ─────────
// Generates a branded, structured PDF for a stored case using pdf-lib
// (pure JS, serverless-safe — no headless browser needed).
//
// Design: professional SOC case file — ScamTracer/Nox branding, case
// meta, verdict + risk, executive summary, findings and evidence,
// threat-intelligence results with source attribution, checks
// performed (and not performed), AI interpretation clearly labeled,
// recommended actions and (when confirmed) reporting guidance, plus
// limitations. Not a raw JSON dump.
//
// Note on language: the PDF body is English (the standard-14 fonts of
// pdf-lib cannot encode Urdu script). The chat caption and the
// in-chat full report follow the user's language; this limitation is
// stated honestly in the delivery message.

import { PDFDocument, StandardFonts, rgb } from "pdf-lib";
import type { PDFFont, PDFPage } from "pdf-lib";
import type { ScanResult } from "./types";
import { VERDICT_LABEL } from "./types";
import { caseRef } from "@/lib/case-ref";
import { riskTierOf } from "./recommendations";

const PAGE_W = 595.28; // A4
const PAGE_H = 841.89;
const M = 52; // margin

const INK = rgb(0.07, 0.09, 0.12);
const MUTED = rgb(0.42, 0.44, 0.5);
const LINE = rgb(0.85, 0.86, 0.89);
const BRAND = rgb(0.04, 0.5, 0.35); // ScamTracer green-teal
const BAND_BG = rgb(0.09, 0.12, 0.16);

const VERDICT_COLOR: Record<string, ReturnType<typeof rgb>> = {
  malicious: rgb(0.72, 0.11, 0.11),
  likely_scam: rgb(0.72, 0.11, 0.11),
  suspicious: rgb(0.71, 0.33, 0.04),
  no_known_threat: rgb(0.02, 0.47, 0.33),
  inconclusive: rgb(0.28, 0.33, 0.41),
};

/** WinAnsi-safe: map fancy punctuation, drop everything else. */
function win(s: string): string {
  return (s ?? "")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\u2026/g, "...")
    .replace(/\u00a0/g, " ")
    .replace(/\u2022/g, "-")
    // strip anything the standard fonts cannot encode (Arabic script,
    // CJK, emoji) — content is preserved in the HTML case file
    .replace(/[^\x20-\x7E\xA0-\xFF\n]/g, "")
    .trimEnd();
}

interface Ctx {
  doc: PDFDocument;
  page: PDFPage;
  y: number;
  regular: PDFFont;
  bold: PDFFont;
  mono: PDFFont;
}

function newPage(ctx: Ctx): void {
  ctx.page = ctx.doc.addPage([PAGE_W, PAGE_H]);
  ctx.y = PAGE_H - M;
}

function ensure(ctx: Ctx, needed: number): void {
  if (ctx.y - needed < M + 20) newPage(ctx);
}

function wrap(text: string, font: PDFFont, size: number, maxW: number): string[] {
  const clean = win(text);
  if (!clean) return [""];
  const lines: string[] = [];
  for (const para of clean.split("\n")) {
    if (!para.trim()) {
      lines.push("");
      continue;
    }
    let line = "";
    for (const word of para.split(/\s+/)) {
      const candidate = line ? `${line} ${word}` : word;
      if (font.widthOfTextAtSize(candidate, size) <= maxW) {
        line = candidate;
      } else {
        if (line) lines.push(line);
        // single overlong token (URL/hash): hard-break
        if (font.widthOfTextAtSize(word, size) > maxW) {
          let chunk = "";
          for (const ch of word) {
            if (font.widthOfTextAtSize(chunk + ch, size) > maxW) {
              lines.push(chunk);
              chunk = ch;
            } else chunk += ch;
          }
          line = chunk;
        } else {
          line = word;
        }
      }
    }
    if (line) lines.push(line);
  }
  return lines;
}

function drawLines(
  ctx: Ctx,
  text: string,
  opts: { size?: number; font?: PDFFont; color?: ReturnType<typeof rgb>; maxW?: number; gap?: number; indent?: number } = {},
): void {
  const size = opts.size ?? 9.5;
  const font = opts.font ?? ctx.regular;
  const maxW = (opts.maxW ?? PAGE_W - M * 2) - (opts.indent ?? 0);
  const gap = opts.gap ?? 3.2;
  for (const line of wrap(text, font, size, maxW)) {
    ensure(ctx, size + gap);
    ctx.page.drawText(line, {
      x: M + (opts.indent ?? 0),
      y: ctx.y - size,
      size,
      font,
      color: opts.color ?? INK,
    });
    ctx.y -= size + gap;
  }
}

function sectionTitle(ctx: Ctx, no: string, title: string): void {
  ensure(ctx, 34);
  ctx.y -= 12;
  ctx.page.drawText(`${no}  ${win(title.toUpperCase())}`, {
    x: M,
    y: ctx.y - 10,
    size: 9,
    font: ctx.bold,
    color: MUTED,
  });
  ctx.y -= 16;
  ctx.page.drawLine({
    start: { x: M, y: ctx.y },
    end: { x: PAGE_W - M, y: ctx.y },
    thickness: 0.7,
    color: LINE,
  });
  ctx.y -= 14;
}

function box(
  ctx: Ctx,
  text: string,
  color: ReturnType<typeof rgb>,
  opts: { size?: number; font?: PDFFont; label?: string } = {},
): void {
  const size = opts.size ?? 9.5;
  const font = opts.font ?? ctx.regular;
  const maxW = PAGE_W - M * 2 - 20;
  const lines = wrap(text, font, size, maxW);
  const labelH = opts.label ? 12 : 0;
  const h = lines.length * (size + 3) + 14 + labelH;
  ensure(ctx, h + 10);
  ctx.page.drawRectangle({
    x: M,
    y: ctx.y - h,
    width: PAGE_W - M * 2,
    height: h,
    color: rgb(0.97, 0.975, 0.985),
    borderColor: LINE,
    borderWidth: 0.8,
    borderOpacity: 1,
  });
  ctx.page.drawRectangle({
    x: M,
    y: ctx.y - h,
    width: 3,
    height: h,
    color,
  });
  let ly = ctx.y - 8;
  if (opts.label) {
    ctx.page.drawText(win(opts.label), {
      x: M + 12,
      y: ly - 7,
      size: 7.5,
      font: ctx.bold,
      color,
    });
    ly -= 14;
  }
  for (const line of lines) {
    ctx.page.drawText(line, { x: M + 12, y: ly - size, size, font, color: INK });
    ly -= size + 3;
  }
  ctx.y -= h + 12;
}

function kvRow(ctx: Ctx, k: string, v: string): void {
  const size = 9.5;
  ensure(ctx, size + 6);
  ctx.page.drawText(win(k), {
    x: M,
    y: ctx.y - size,
    size,
    font: ctx.bold,
    color: MUTED,
  });
  ctx.page.drawText(win(v), {
    x: M + 130,
    y: ctx.y - size,
    size,
    font: ctx.regular,
    color: INK,
  });
  ctx.y -= size + 5;
}

/** Generate the PDF for a case. Never throws outward — callers catch. */
export async function generateCasePdf(c: ScanResult): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.setTitle(`ScamTracer case ${caseRef(c.token)}`);
  doc.setProducer("ScamTracer engine");
  doc.setCreator("ScamTracer / Nox");

  const regular = await doc.embedFont(StandardFonts.Helvetica);
  const bold = await doc.embedFont(StandardFonts.HelveticaBold);
  const mono = await doc.embedFont(StandardFonts.Courier);

  const ctx: Ctx = { doc, page: doc.addPage([PAGE_W, PAGE_H]), y: PAGE_H - M, regular, bold, mono };

  // ── header band ──
  const bandH = 92;
  ctx.page.drawRectangle({
    x: 0,
    y: PAGE_H - bandH,
    width: PAGE_W,
    height: bandH,
    color: BAND_BG,
  });
  ctx.page.drawText("NOX", {
    x: M,
    y: PAGE_H - 38,
    size: 20,
    font: bold,
    color: rgb(1, 1, 1),
  });
  ctx.page.drawText("SCAMTRACER", {
    x: M + 52,
    y: PAGE_H - 38,
    size: 20,
    font: regular,
    color: rgb(0.55, 0.75, 0.68),
  });
  ctx.page.drawText("SCAM DETECTION & TRACE ENGINE - CASE FILE", {
    x: M,
    y: PAGE_H - 54,
    size: 7.5,
    font: mono,
    color: rgb(0.55, 0.62, 0.68),
  });
  ctx.page.drawText(win(`CASE ${caseRef(c.token)}`), {
    x: PAGE_W - M - mono.widthOfTextAtSize(win(`CASE ${caseRef(c.token)}`), 10),
    y: PAGE_H - 38,
    size: 10,
    font: mono,
    color: rgb(1, 1, 1),
  });
  ctx.page.drawText(win(`${new Date(c.createdAt).toUTCString()}`), {
    x: PAGE_W - M - mono.widthOfTextAtSize(win(new Date(c.createdAt).toUTCString()), 7),
    y: PAGE_H - 50,
    size: 7,
    font: mono,
    color: rgb(0.7, 0.75, 0.8),
  });
  ctx.page.drawText(win(`engine ${c.engineVersion} · channel ${c.channel} · duration ${c.durationMs} ms`), {
    x: PAGE_W - M - mono.widthOfTextAtSize(win(`engine ${c.engineVersion} · channel ${c.channel} · duration ${c.durationMs} ms`), 7),
    y: PAGE_H - 62,
    size: 7,
    font: mono,
    color: rgb(0.7, 0.75, 0.8),
  });
  ctx.y = PAGE_H - bandH - 24;

  // ── verdict ──
  const vColor = VERDICT_COLOR[c.verdict] ?? MUTED;
  ctx.page.drawText(win(VERDICT_LABEL[c.verdict] ?? c.verdict.toUpperCase()), {
    x: M,
    y: ctx.y - 22,
    size: 26,
    font: bold,
    color: vColor,
  });
  ctx.page.drawText(win(`Risk ${c.riskScore}/100  (${riskTierOf(c.riskScore)} tier)`), {
    x: PAGE_W - M - bold.widthOfTextAtSize(win(`Risk ${c.riskScore}/100  (${riskTierOf(c.riskScore)} tier)`), 12),
    y: ctx.y - 18,
    size: 12,
    font: bold,
    color: vColor,
  });
  ctx.y -= 30;
  drawLines(ctx, `Subject examined: ${c.inputType} — ${c.inputPreview}`, { color: MUTED, size: 9 });
  ctx.y -= 4;

  box(ctx, c.summary, BRAND, { label: "EXECUTIVE SUMMARY", size: 10 });
  box(ctx, c.recommendedAction, rgb(0.71, 0.33, 0.04), { label: "RECOMMENDED ACTION", size: 10 });
  if (c.guidance) box(ctx, c.guidance, rgb(0.72, 0.11, 0.11), { label: "REPORTING & PROTECTION (CONFIRMED)", size: 9.5 });

  // ── metrics ──
  sectionTitle(ctx, "01", "Assessment");
  kvRow(ctx, "Risk score", `${c.riskScore}/100`);
  kvRow(ctx, "Severity", c.severity.toUpperCase());
  kvRow(ctx, "Confidence", c.confidence.toUpperCase());
  kvRow(ctx, "Input type", c.inputType);
  kvRow(ctx, "Databases queried", `${c.databases.length} (${c.databases.filter((d) => d.status === "hit").length} hits)`);

  // threat profile bars
  if (c.categories.length) {
    ctx.y -= 6;
    for (const cat of c.categories) {
      ensure(ctx, 16);
      ctx.page.drawText(win(cat.subject), {
        x: M,
        y: ctx.y - 8,
        size: 8.5,
        font: ctx.regular,
        color: MUTED,
      });
      const barX = M + 150;
      const barW = PAGE_W - M * 2 - 190;
      ctx.page.drawRectangle({
        x: barX,
        y: ctx.y - 11,
        width: barW,
        height: 7,
        color: rgb(0.93, 0.94, 0.95),
      });
      ctx.page.drawRectangle({
        x: barX,
        y: ctx.y - 11,
        width: Math.max(1, (barW * Math.min(100, Math.max(0, cat.score))) / 100),
        height: 7,
        color: cat.score >= 50 ? rgb(0.72, 0.11, 0.11) : cat.score >= 25 ? rgb(0.71, 0.33, 0.04) : BRAND,
      });
      ctx.page.drawText(String(cat.score), {
        x: barX + barW + 8,
        y: ctx.y - 8,
        size: 8.5,
        font: ctx.mono,
        color: INK,
      });
      ctx.y -= 16;
    }
  }

  // ── evidence ──
  sectionTitle(ctx, "02", "Evidence ledger (verified findings)");
  if (c.findings.length === 0) {
    drawLines(ctx, "No material findings were recorded for this artifact.", { color: MUTED });
  } else {
    for (const f of c.findings.slice(0, 20)) {
      const sev = f.severity.toUpperCase();
      drawLines(ctx, `[${sev}] ${f.title}`, { font: ctx.bold, size: 9.5 });
      drawLines(ctx, `${f.observation}  (source: ${f.source}, confidence: ${f.confidence})`, {
        size: 8.8,
        color: MUTED,
        indent: 14,
      });
      ctx.y -= 3;
    }
    if (c.findings.length > 20) {
      drawLines(ctx, `... ${c.findings.length - 20} additional findings in the HTML case file.`, { color: MUTED });
    }
  }

  // ── databases ──
  sectionTitle(ctx, "03", "Threat-intelligence queries");
  if (c.databases.length === 0) {
    drawLines(ctx, "No databases were queried for this input type.", { color: MUTED });
  } else {
    for (const d of c.databases) {
      ensure(ctx, 22);
      const status = d.status.toUpperCase();
      const color = d.status === "hit" ? rgb(0.72, 0.11, 0.11) : d.status === "clean" ? rgb(0.02, 0.47, 0.33) : MUTED;
      ctx.page.drawText(win(`${d.name}  -  ${status}`), {
        x: M,
        y: ctx.y - 9,
        size: 9,
        font: ctx.bold,
        color,
      });
      ctx.page.drawText(win(`${d.latencyMs} ms`), {
        x: PAGE_W - M - mono.widthOfTextAtSize(`${d.latencyMs} ms`, 8),
        y: ctx.y - 9,
        size: 8,
        font: ctx.mono,
        color: MUTED,
      });
      ctx.y -= 14;
      if (d.detail) drawLines(ctx, d.detail, { size: 8.6, color: MUTED, indent: 14 });
      ctx.y -= 2;
    }
  }

  // ── methodology ──
  sectionTitle(ctx, "04", "Methodology & transparency");
  drawLines(ctx, "Checks performed:", { font: ctx.bold, size: 9.5 });
  for (const chk of c.checks) {
    const statusLabel =
      chk.status === "ok" ? "RAN" :
      chk.status === "error" ? "FAILED" :
      chk.status === "unavailable" ? "UNAVAILABLE" : "NOT APPLICABLE";
    drawLines(ctx, `- ${chk.name} [${statusLabel}]${chk.detail ? ` - ${chk.detail}` : ""}`, {
      size: 8.8,
      color: chk.status === "ok" ? INK : MUTED,
      indent: 8,
    });
  }
  ctx.y -= 4;
  drawLines(
    ctx,
    "The verdict, risk score and evidence are produced by deterministic engine logic. AI (where available) writes the plain-language explanation only and can never change the verdict or invent findings.",
    { size: 8.6, color: MUTED },
  );

  // ── AI read ──
  if (c.aiAnalysis) {
    sectionTitle(ctx, "05", "AI interpretation (not a technical finding)");
    drawLines(ctx, c.aiAnalysis.assessment, { size: 9.5 });
    if (c.aiAnalysis.limitations.length) {
      ctx.y -= 3;
      drawLines(ctx, "Limitations:", { font: ctx.bold, size: 9.5 });
      for (const lim of c.aiAnalysis.limitations) {
        drawLines(ctx, `- ${lim}`, { size: 8.8, color: MUTED, indent: 8 });
      }
    }
  }

  // ── file specimen ──
  if (c.file) {
    sectionTitle(ctx, c.aiAnalysis ? "06" : "05", "File specimen");
    kvRow(ctx, "Name", c.file.name);
    kvRow(ctx, "Size", `${c.file.size} bytes`);
    kvRow(ctx, "MIME", c.file.mime || "unknown");
    kvRow(ctx, "Detected as", c.file.category ?? "none");
    drawLines(ctx, `sha256: ${c.file.sha256}`, { font: ctx.mono, size: 8.5 });
    ctx.y -= 3;
    for (const e of c.file.engines) {
      drawLines(ctx, `- ${e.name}: ${e.status.toUpperCase()} — ${e.detail}`, { size: 8.8 });
    }
  }

  // ── footer ──
  ensure(ctx, 40);
  ctx.y -= 10;
  ctx.page.drawLine({
    start: { x: M, y: ctx.y },
    end: { x: PAGE_W - M, y: ctx.y },
    thickness: 0.7,
    color: LINE,
  });
  ctx.y -= 14;
  drawLines(
    ctx,
    "Automated analysis by ScamTracer (scamtracer-nox.vercel.app) - assistive, not legal proof. Report confirmed incidents through the official channels of your jurisdiction.",
    { size: 7.8, color: MUTED },
  );
  drawLines(ctx, `Case ${caseRef(c.token)} - confidential`, { size: 7.8, font: ctx.mono, color: MUTED });

  return doc.save();
}
