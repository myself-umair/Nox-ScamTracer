// ── ScamTracer · Case-file HTML report ─────────────────────────────
// renderCaseFileReport(c) → a complete standalone HTML document that
// looks like a real SOC case file: light paper, amber accents, inline
// SVG only (no external images), print-ready A4 layout.

import type { ScanResult, Severity, Verdict } from "./types";
import { VERDICT_LABEL } from "./types";
import { ENGINE_VERSION } from "./version";
import { caseRef } from "@/lib/case-ref";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const VERDICT_COLOR: Record<Verdict, string> = {
  malicious: "#b91c1c",
  likely_scam: "#b91c1c",
  suspicious: "#b45309",
  no_known_threat: "#047857",
  inconclusive: "#475569",
};

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#b91c1c",
  high: "#c2410c",
  medium: "#b45309",
  low: "#475569",
  info: "#64748b",
};

function scoreColor(score: number): string {
  if (score >= 70) return "#b91c1c";
  if (score >= 40) return "#b45309";
  if (score >= 25) return "#475569";
  return "#047857";
}

function dbStatusText(status: string): string {
  return status.toUpperCase();
}

function dbStatusColor(status: string): string {
  if (status === "hit") return "#b91c1c";
  if (status === "clean") return "#047857";
  if (status === "error") return "#b91c1c";
  return "#475569";
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function timeOf(d: Date): string {
  return d.toLocaleTimeString("en-GB", { hour12: false });
}

const LOGO_SVG = `
<svg width="40" height="40" viewBox="0 0 34 34" fill="none" aria-hidden="true">
  <circle cx="14" cy="14" r="9.5" stroke="#b45309" stroke-width="2.2"/>
  <line x1="21.5" y1="21.5" x2="30" y2="30" stroke="#b45309" stroke-width="2.6" stroke-linecap="round"/>
  <ellipse cx="14" cy="17.2" rx="3.1" ry="2.5" fill="#b45309"/>
  <circle cx="10.1" cy="13.6" r="1.5" fill="#b45309"/>
  <circle cx="14" cy="12.3" r="1.5" fill="#b45309"/>
  <circle cx="17.9" cy="13.6" r="1.5" fill="#b45309"/>
</svg>`;

/** Risk gauge: 120×66 SVG semicircle arc, colored by score band. */
function gaugeSvg(score: number, color: string): string {
  const arc = Math.PI * 48; // semicircle length for r=48
  const filled = Math.max(0, Math.min(1, score / 100)) * arc;
  return `
<svg class="gauge" viewBox="0 0 120 70" width="120" height="70" role="img" aria-label="Risk score ${score} of 100">
  <path d="M 12 62 A 48 48 0 0 1 108 62" fill="none" stroke="#e7e2d8" stroke-width="9" stroke-linecap="round"/>
  <path d="M 12 62 A 48 48 0 0 1 108 62" fill="none" stroke="${color}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${filled.toFixed(1)} 200"/>
  <text x="60" y="52" text-anchor="middle" font-size="24" font-weight="700" fill="#111111" font-family="JetBrains Mono, Consolas, monospace">${score}</text>
</svg>`;
}

export function renderCaseFileReport(c: ScanResult): string {
  const created = new Date(c.createdAt);
  const vColor = VERDICT_COLOR[c.verdict] ?? "#475569";
  const hits = c.databases.filter((d) => d.status === "hit");

  // chain-of-custody stages reconstructed from the case's own duration —
  // labeled as derived (the pipeline runs server-side in one pass)
  const at = (frac: number) => new Date(created.getTime() + c.durationMs * frac);
  const stages: { label: string; time: Date; note: string }[] = [
    { label: "Received", time: created, note: `${c.inputType} accepted · channel ${c.channel}` },
    { label: "Intel database checks", time: at(0.12), note: `${c.databases.length} databases queried · ${hits.length} hit${hits.length === 1 ? "" : "s"}` },
    { label: "Deterministic heuristics", time: at(0.4), note: "40+ rule families evaluated" },
    { label: "Evidence correlation", time: at(0.68), note: `${c.findings.length} verified finding${c.findings.length === 1 ? "" : "s"} weighed` },
    { label: "Verdict issued", time: at(1), note: `${VERDICT_LABEL[c.verdict]} · risk ${c.riskScore}/100` },
  ];

  const findingsRows = c.findings.length
    ? c.findings
        .map(
          (f, i) => `
        <tr>
          <td class="mono dim">${String(i + 1).padStart(2, "0")}</td>
          <td><span class="chip" style="color:${SEVERITY_COLOR[f.severity]};border-color:${SEVERITY_COLOR[f.severity]}40">${esc(f.severity.toUpperCase())}</span></td>
          <td class="strong">${esc(f.title)}</td>
          <td class="dim">${esc(f.source)}</td>
          <td class="dim">${esc(f.observation)}</td>
        </tr>`,
        )
        .join("")
    : `<tr><td colspan="5" class="dim" style="text-align:center;padding:18px">No material findings recorded.</td></tr>`;

  const bars = c.categories
    .map(
      (cat) => `
      <div class="bar-row">
        <div class="bar-label mono">${esc(cat.subject.toUpperCase())}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${cat.score}%;background:${scoreColor(cat.score)}"></div></div>
        <div class="bar-value mono">${cat.score}</div>
      </div>`,
    )
    .join("");

  const indicatorChips = c.indicators.length
    ? c.indicators
        .map(
          (i) =>
            `<span class="chip wide mono">${esc(i.type)} · ${esc(i.display ?? i.value)}</span>`,
        )
        .join("")
    : `<span class="dim">none</span>`;

  const dbRows = c.databases.length
    ? c.databases
        .map(
          (d) => `
        <tr>
          <td class="strong">${esc(d.name)}</td>
          <td class="mono dim">${esc(d.kind)}</td>
          <td><span class="chip mono" style="color:${dbStatusColor(d.status)};border-color:${dbStatusColor(d.status)}40">${dbStatusText(d.status)}</span></td>
          <td class="mono dim">${d.latencyMs} ms</td>
          <td class="dim">${esc(d.detail ?? "—")}</td>
        </tr>`,
        )
        .join("")
    : `<tr><td colspan="5" class="dim" style="text-align:center;padding:18px">No databases queried for this input type.</td></tr>`;

  const fileSection = c.file
    ? `
  <section id="file" class="section">
    <h2>File specimen</h2>
    <div class="file-grid">
      <div><div class="k mono">NAME</div><div class="strong">${esc(c.file.name)}</div></div>
      <div><div class="k mono">SIZE</div><div class="strong">${formatBytes(c.file.size)}</div></div>
      <div><div class="k mono">MIME</div><div class="strong">${esc(c.file.mime || "unknown")}</div></div>
      <div><div class="k mono">DETECTED FAMILY</div><div class="strong">${esc(c.file.category ?? "none")}</div></div>
    </div>
    <div class="hash-block mono">sha256 &nbsp;${esc(c.file.sha256)}</div>
    <table class="table engines">
      <thead><tr><th>Engine</th><th>Result</th><th>Detail</th></tr></thead>
      <tbody>
        ${c.file.engines
          .map(
            (e) => `
        <tr>
          <td class="strong">${esc(e.name)}</td>
          <td><span class="chip mono" style="color:${e.status === "malicious" ? "#b91c1c" : e.status === "suspicious" ? "#b45309" : "#047857"};border-color:${e.status === "malicious" ? "#b91c1c40" : e.status === "suspicious" ? "#b4530940" : "#04785740"}">${e.status.toUpperCase()}</span></td>
          <td class="dim">${esc(e.detail)}</td>
        </tr>`,
          )
          .join("")}
      </tbody>
    </table>
  </section>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ScamTracer · Case ${esc(caseRef(c.token))}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { background: #faf9f6; }
  body {
    font-family: 'Inter', -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    color: #111111;
    font-size: 14px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
    /* long URLs, tokens and specimen text wrap instead of forcing
       horizontal scrolling or clipping content */
    overflow-wrap: anywhere;
  }
  .mono, code { font-family: 'JetBrains Mono', 'SFMono-Regular', Consolas, 'Liberation Mono', monospace; }
  .page { max-width: 900px; margin: 0 auto; padding: 48px 44px 40px; }

  /* header */
  header.band {
    display: flex; justify-content: space-between; align-items: flex-start;
    padding-bottom: 22px; border-bottom: 1px solid #e7e2d8; margin-bottom: 30px;
  }
  .mark { display: flex; align-items: center; gap: 13px; }
  .mark .wordmark { font-weight: 800; letter-spacing: 0.12em; font-size: 15px; }
  .mark .wordmark .amber { color: #b45309; }
  .mark .tagline { font-size: 11px; letter-spacing: 0.22em; color: #6b6455; margin-top: 3px; }
  .case-meta { text-align: right; font-size: 11.5px; color: #57503f; }
  .case-meta .label {
    display: inline-block; font-family: 'JetBrains Mono', monospace; font-size: 10px;
    letter-spacing: 0.24em; color: #b45309; border: 1px solid #e7e2d8;
    padding: 3px 9px; margin-bottom: 7px; background: #ffffff;
  }
  .case-meta .row { margin-top: 2px; }

  /* verdict */
  .verdict-label {
    font-size: 34px; font-weight: 800; letter-spacing: 0.01em; line-height: 1.15;
  }
  .verdict-sub { color: #57503f; margin-top: 4px; font-size: 13px; }
  .summary { margin-top: 14px; max-width: 68ch; }
  .action {
    margin-top: 20px; border: 1px solid #e7e2d8; border-left: 4px solid #b45309;
    background: #ffffff; padding: 14px 18px; max-width: 68ch;
  }
  .action .k { font-size: 10px; letter-spacing: 0.22em; color: #b45309; margin-bottom: 5px; font-family: 'JetBrains Mono', monospace; }

  /* metrics */
  .metrics {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin: 30px 0 34px;
  }
  .metric {
    border: 1px solid #e7e2d8; background: #ffffff; padding: 14px 16px; text-align: center;
  }
  .metric .k { font-size: 9.5px; letter-spacing: 0.2em; color: #6b6455; font-family: 'JetBrains Mono', monospace; margin-bottom: 8px; }
  .metric .v { font-size: 16px; font-weight: 700; }
  .metric .v .unit { font-size: 11px; color: #6b6455; font-weight: 500; }

  /* sections */
  .section { margin-top: 34px; }
  h2 {
    font-size: 11px; letter-spacing: 0.26em; text-transform: uppercase; color: #111111;
    border-bottom: 1px solid #e7e2d8; padding-bottom: 9px; margin-bottom: 16px; font-weight: 700;
  }
  h2 .no { color: #b45309; font-family: 'JetBrains Mono', monospace; margin-right: 8px; }

  /* bars */
  .bar-row { display: grid; grid-template-columns: 190px 1fr 44px; align-items: center; gap: 14px; margin-bottom: 11px; }
  .bar-label { font-size: 10px; letter-spacing: 0.08em; color: #57503f; }
  .bar-track { height: 9px; background: #efece4; border: 1px solid #e7e2d8; }
  .bar-fill { height: 100%; }
  .bar-value { font-size: 11px; text-align: right; color: #111111; }

  /* tables */
  .table { width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e7e2d8; }
  .table th {
    text-align: left; font-size: 9.5px; letter-spacing: 0.18em; color: #6b6455;
    padding: 10px 12px; border-bottom: 1px solid #e7e2d8; background: #f5f2ea;
    font-family: 'JetBrains Mono', monospace; font-weight: 600;
  }
  .table td { padding: 10px 12px; border-bottom: 1px solid #efece4; vertical-align: top; font-size: 12.5px; }
  .table tr:last-child td { border-bottom: none; }
  .strong { font-weight: 600; }
  .dim { color: #57503f; }
  td.obs, td.detail-col { max-width: 340px; }

  /* chips — indicator values can be long URLs or full specimen text:
     they must wrap instead of forcing horizontal scroll */
  .chip {
    display: inline-block; border: 1px solid #e7e2d8; padding: 1px 7px; font-size: 9.5px;
    letter-spacing: 0.06em; background: #ffffff; white-space: nowrap;
  }
  .chip.wide {
    padding: 3px 9px; font-size: 11px; margin: 0 6px 6px 0;
    white-space: normal; overflow-wrap: anywhere; word-break: break-word;
    line-height: 1.5;
  }
  .chips { line-height: 2.2; }

  /* file */
  .file-grid { display: grid; grid-template-columns: 2fr 1fr 1.4fr 1.6fr; gap: 14px; margin-bottom: 14px; }
  .file-grid .k { font-size: 9px; letter-spacing: 0.18em; color: #6b6455; margin-bottom: 3px; font-family: 'JetBrains Mono', monospace; }
  .hash-block {
    background: #f5f2ea; border: 1px solid #e7e2d8; padding: 12px 14px;
    font-size: 12px; word-break: break-all; margin-bottom: 14px; color: #111111;
  }

  /* custody */
  .custody { border-left: 2px solid #e7e2d8; margin-left: 7px; padding-left: 22px; }
  .stage { position: relative; padding-bottom: 17px; }
  .stage:last-child { padding-bottom: 0; }
  .stage::before {
    content: ""; position: absolute; left: -27.5px; top: 4px; width: 9px; height: 9px;
    border-radius: 50%; background: #faf9f6; border: 2px solid #b45309;
  }
  .stage .t { font-family: 'JetBrains Mono', monospace; font-size: 10.5px; color: #b45309; letter-spacing: 0.05em; }
  .stage .l { font-weight: 600; font-size: 13px; margin: 1px 0; }
  .stage .n { color: #57503f; font-size: 12px; }

  footer {
    margin-top: 40px; padding-top: 16px; border-top: 1px solid #e7e2d8;
    display: flex; justify-content: space-between; gap: 20px; flex-wrap: wrap;
    font-size: 11px; color: #6b6455;
  }

  @page { size: A4; margin: 14mm; }
  .page-break { break-before: page; }
  @media print {
    body { background: #ffffff; }
    .page { padding: 0; max-width: none; }
    .metric, .table, .action, .hash-block { background: #ffffff; }
  }
  @media (max-width: 720px) {
    .page { padding: 28px 20px; }
    .metrics { grid-template-columns: repeat(2, 1fr); }
    header.band { flex-direction: column; gap: 16px; }
    .case-meta { text-align: left; }
    .file-grid { grid-template-columns: 1fr 1fr; }
    .bar-row { grid-template-columns: 130px 1fr 38px; }
  }
</style>
</head>
<body>
<div class="page">

  <header class="band">
    <div class="mark">
      ${LOGO_SVG}
      <div>
        <div class="wordmark">NOX <span class="amber">·</span> SCAMTRACER</div>
        <div class="tagline">SCAM DETECTION &amp; TRACE ENGINE</div>
      </div>
    </div>
    <div class="case-meta mono">
      <div><span class="label">CASE FILE</span></div>
      <div class="row">Ref. <strong>${esc(caseRef(c.token))}</strong></div>
      <div class="row">ID ${esc(c.token)}</div>
      <div class="row">${esc(created.toUTCString())}</div>
      <div class="row">engine ${esc(c.engineVersion || ENGINE_VERSION)}</div>
    </div>
  </header>

  <section class="section" style="margin-top:0">
    <div class="verdict-label" style="color:${vColor}">${esc(VERDICT_LABEL[c.verdict] ?? c.verdict)}</div>
    <div class="verdict-sub">Subject examined: <strong>${esc(c.inputType)}</strong> — ${esc(c.inputPreview)}</div>
    <p class="summary">${esc(c.summary)}</p>
    <div class="action">
      <div class="k">RECOMMENDED ACTION</div>
      <div>${esc(c.recommendedAction)}</div>
    </div>
  </section>

  <div class="metrics">
    <div class="metric">
      <div class="k">RISK SCORE</div>
      ${gaugeSvg(c.riskScore, scoreColor(c.riskScore))}
      <div class="v mono" style="margin-top:2px">${c.riskScore}<span class="unit">/100</span></div>
    </div>
    <div class="metric">
      <div class="k">CONFIDENCE</div>
      <div class="v" style="margin-top:16px">${esc(c.confidence.toUpperCase())}</div>
    </div>
    <div class="metric">
      <div class="k">SEVERITY</div>
      <div class="v" style="margin-top:16px;color:${SEVERITY_COLOR[c.severity]}">${esc(c.severity.toUpperCase())}</div>
    </div>
    <div class="metric">
      <div class="k">DURATION</div>
      <div class="v mono" style="margin-top:16px">${c.durationMs}<span class="unit"> ms</span></div>
    </div>
    <div class="metric">
      <div class="k">DATABASES QUERIED</div>
      <div class="v mono" style="margin-top:16px">${c.databases.length}<span class="unit"> · ${hits.length} hit${hits.length === 1 ? "" : "s"}</span></div>
    </div>
  </div>

  <section id="profile" class="section">
    <h2><span class="no">01</span>Threat profile</h2>
    ${bars}
  </section>

  <section id="evidence" class="section page-break">
    <h2><span class="no">02</span>Evidence ledger</h2>
    <table class="table">
      <thead><tr><th style="width:34px">#</th><th style="width:86px">SEVERITY</th><th style="width:200px">FINDING</th><th style="width:150px">SOURCE</th><th class="obs">OBSERVATION</th></tr></thead>
      <tbody>${findingsRows}</tbody>
    </table>
  </section>

  <section id="indicators" class="section">
    <h2><span class="no">03</span>Indicators of interest</h2>
    <div class="chips">${indicatorChips}</div>
  </section>

  <section id="databases" class="section page-break">
    <h2><span class="no">04</span>Database queries</h2>
    <table class="table">
      <thead><tr><th style="width:170px">NAME</th><th style="width:80px">KIND</th><th style="width:90px">STATUS</th><th style="width:80px">LATENCY</th><th class="detail-col">DETAIL</th></tr></thead>
      <tbody>${dbRows}</tbody>
    </table>
  </section>
  ${fileSection}

  <section id="custody" class="section">
    <h2><span class="no">${c.file ? "06" : "05"}</span>Chain of custody <span style="font-weight:400;text-transform:none;letter-spacing:0;color:#6b6455">· reconstructed from case timing</span></h2>
    <div class="custody">
      ${stages
        .map(
          (s) => `
      <div class="stage">
        <div class="t">${esc(timeOf(s.time))}</div>
        <div class="l">${esc(s.label)}</div>
        <div class="n">${esc(s.note)}</div>
      </div>`,
        )
        .join("")}
    </div>
  </section>

  <footer>
    <div>Automated analysis by ScamTracer — assistive, not legal proof.</div>
    <div class="mono">Confidential · Case ${esc(caseRef(c.token))}</div>
  </footer>

</div>
</body>
</html>`;
}
