// ── ScamTracer · File investigation pipeline ────────────────────────
// Byte-level analysis: magic-byte sniffing, SHA-256 fingerprinting,
// EICAR static AV scan, dangerous-extension / macro / obfuscation
// rules, then the shared intel lookups (MalwareBazaar + VirusTotal)
// and the common orchestration tail (scorer → Nox voice → persist).

import { createHash } from "node:crypto";
import type {
  Check, FileEngineResult, FileReport, Finding, Indicator, Severity,
} from "./types";
import type { ScanExit } from "./exit";
import { analyzeMessageText } from "./heuristics";
import { checkIntelDatabases } from "./feeds";
import { vtCheckFileHash } from "./virustotal";
import { correlate } from "./correlation";
import { computeCategories, computeRiskScore } from "./scorer";
import { ensureIntelSeeded } from "./seed";
import { finalizeCase } from "./finalize";
import type { ResponseLang } from "./language";

const MAX_FILE_BYTES = 10 * 1024 * 1024;

// The standard EICAR test string (68 bytes). Matched case-sensitively
// after stripping CR/LF so the signature may be split across lines.
const EICAR_SIGNATURE =
  "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

const DANGEROUS_HIGH = new Set(["exe", "scr", "hta", "lnk", "iso"]);
const DANGEROUS_MEDIUM = new Set([
  "js", "vbs", "ps1", "bat", "cmd", "img", "apk", "msi", "jar", "dll",
  "com", "pif", "reg",
]);

const DOUBLE_EXT_RE =
  /\.(pdf|jpe?g|png|gif|docx?|xlsx?|pptx?|txt|csv)\.(exe|scr|js|vbs|ps1|bat|cmd|hta|lnk|iso|img|apk|msi|jar|dll|com|pif|reg)$/i;

let seq = 0;
const now = () => new Date().toISOString();
function ff(
  type: Finding["type"],
  title: string,
  observation: string,
  severity: Severity,
  confidence: Finding["confidence"],
  independenceGroup: string,
): Finding {
  return {
    id: `fa-${++seq}-${Date.now().toString(36)}`,
    type, title, observation,
    source: "ScamTracer file analysis",
    severity, confidence, independenceGroup,
    observedAt: now(),
  };
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// ── Magic-byte sniffing ────────────────────────────────────────────

interface Sniff {
  family: "executable" | "archive" | "pdf" | "image" | "script" | "text" | "binary";
  label: string;
  mime: string;
  analyzable: boolean;
}

function sniffMagic(b: Buffer): Sniff {
  const head = b.subarray(0, 8);
  const ascii = b.subarray(0, 512).toString("latin1");

  if (head.length >= 2 && head[0] === 0x4d && head[1] === 0x5a)
    return { family: "executable", label: "Windows executable (MZ header)", mime: "application/x-msdownload", analyzable: false };
  if (head.length >= 3 && head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05 || head[2] === 0x07))
    return { family: "archive", label: "ZIP container (Office document or Java archive)", mime: "application/zip", analyzable: false };
  if (head.length >= 2 && head[0] === 0x37 && head[1] === 0x7a)
    return { family: "archive", label: "7-Zip archive", mime: "application/x-7z-compressed", analyzable: false };
  if (ascii.startsWith("Rar!"))
    return { family: "archive", label: "RAR archive", mime: "application/vnd.rar", analyzable: false };
  if (ascii.startsWith("%PDF"))
    return { family: "pdf", label: "PDF document", mime: "application/pdf", analyzable: false };
  if (ascii.startsWith("GIF8"))
    return { family: "image", label: "GIF image", mime: "image/gif", analyzable: false };
  if (head.length >= 4 && head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47)
    return { family: "image", label: "PNG image", mime: "image/png", analyzable: false };
  if (head.length >= 3 && head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff)
    return { family: "image", label: "JPEG image", mime: "image/jpeg", analyzable: false };
  if (ascii.startsWith("#!")) {
    const firstLine = ascii.slice(0, ascii.indexOf("\n") > 0 ? ascii.indexOf("\n") : 60).trim();
    return { family: "script", label: `Executable script (${firstLine.slice(0, 48)})`, mime: "text/x-shellscript", analyzable: true };
  }
  if (ascii.startsWith("<?php"))
    return { family: "script", label: "PHP script", mime: "application/x-php", analyzable: true };

  const sample = b.subarray(0, 2048);
  if (sample.length > 0) {
    let printable = 0;
    for (const byte of sample) {
      if (byte === 0x09 || byte === 0x0a || byte === 0x0d || (byte >= 0x20 && byte <= 0x7e)) printable++;
    }
    if (printable / sample.length > 0.85)
      return { family: "text", label: "Plain text / markup", mime: "text/plain", analyzable: true };
  }
  return { family: "binary", label: "Unrecognized binary data", mime: "application/octet-stream", analyzable: false };
}

function declaredFamily(mime: string): string | null {
  const m = mime.toLowerCase().split(";")[0].trim();
  if (!m) return null;
  if (m.startsWith("image/")) return "image";
  if (m.startsWith("text/")) return "text";
  if (m === "application/pdf") return "pdf";
  if (/(zip|x-zip|officedocument|msword|rtf|7z|rar|tar|gzip)/.test(m)) return "archive";
  if (/(msdownload|x-executable|x-dosexec|x-msi|bat)/.test(m)) return "executable";
  if (m.startsWith("audio/") || m.startsWith("video/")) return "av";
  return null; // unknown / octet-stream → compatible with anything
}

// ── File investigation ─────────────────────────────────────────────

export async function runFileInvestigation(
  file: File,
  channel: "web" | "whatsapp",
  lang?: ResponseLang,
): Promise<ScanExit> {
  const t0 = Date.now();
  try {
    await ensureIntelSeeded();
  } catch (e) {
    console.error("[scamtracer] intel seed failed (continuing)", e);
  }

  if (file.size > MAX_FILE_BYTES) {
    return {
      ok: false,
      status: "too_large",
      message: `That file is ${formatSize(file.size)} — Nox investigates files up to 10 MB. Send a smaller one.`,
    };
  }

  const buf = Buffer.from(await file.arrayBuffer());
  const sha256 = createHash("sha256").update(buf).digest("hex");
  const name = file.name || "unnamed";
  const lowerName = name.toLowerCase();
  const ext = lowerName.includes(".") ? lowerName.split(".").pop() ?? "" : "";

  // normalized (CR/LF stripped) latin1 view for signature matching
  const flat = buf.toString("latin1").replace(/[\r\n]+/g, "");

  const sniff = sniffMagic(buf);
  const findings: Finding[] = [];
  const checks: Check[] = [
    {
      name: "File intake & magic-byte analysis",
      status: "ok",
      detail: `${sniff.label} · ${formatSize(file.size)}`,
      ms: 1,
    },
    {
      name: "SHA-256 fingerprint",
      status: "ok",
      detail: `${sha256.slice(0, 16)}…`,
      ms: 1,
    },
  ];

  // 1 · declared mime vs sniffed content
  const declared = file.type || "";
  const dFamily = declaredFamily(declared);
  const sniffFamily = sniff.family === "script" ? "text" : sniff.family;
  if (dFamily && dFamily !== "av" && dFamily !== sniffFamily) {
    findings.push(ff(
      "file_analysis",
      "Declared file type doesn't match its content",
      `"${name}" claims to be ${declared}, but its bytes look like: ${sniff.label}. Mismatched headers are a classic malware disguise.`,
      sniff.family === "executable" ? "high" : "medium",
      "high",
      "file-mime-mismatch",
    ));
  }

  // 2 · EICAR static signature
  const eicarFound = flat.includes(EICAR_SIGNATURE);
  if (eicarFound) {
    findings.push(ff(
      "file_analysis",
      "EICAR antivirus test-file signature detected",
      "The standard EICAR test signature was found in the file body. Every antivirus engine should flag this sample — it is the industry's deliberate test case for exactly that.",
      "critical",
      "high",
      "file-eicar",
    ));
  }
  checks.push({
    name: "Static AV signature scan",
    status: "ok",
    detail: eicarFound ? "EICAR test signature matched" : "no static signatures matched",
    ms: 1,
  });

  // 3 · dangerous extension
  let flaggedExt: string | null = null;
  if (DANGEROUS_HIGH.has(ext) || DANGEROUS_MEDIUM.has(ext)) flaggedExt = ext;
  if (flaggedExt) {
    findings.push(ff(
      "file_analysis",
      `Dangerous file extension (.${flaggedExt})`,
      `"${name}" is a type that can execute code on your device${DANGEROUS_HIGH.has(flaggedExt) ? " — one of the most abused formats in malware delivery" : ""}. Never open files like this from untrusted chats.`,
      DANGEROUS_HIGH.has(flaggedExt) ? "high" : "medium",
      "high",
      "file-dangerous-ext",
    ));
  }
  if (DOUBLE_EXT_RE.test(name)) {
    findings.push(ff(
      "file_analysis",
      "Double extension disguises an executable",
      `"${name}" pretends to be a document but actually ends in an executable type. This is one of the oldest tricks in malware delivery.`,
      "critical",
      "high",
      "file-double-ext",
    ));
  }

  // 4 · macro markers
  const macroFound = flat.includes("vbaProject.bin");
  if (macroFound) {
    findings.push(ff(
      "file_analysis",
      "Macro-enabled Office document",
      "The file contains a vbaProject.bin macro store. Document macros are the most common way poisoned Office files drop malware.",
      "high",
      "high",
      "file-macro",
    ));
  }

  // 5 · text-like content analysis (scripts, html, plain text)
  let obfuscationHit = false;
  let embeddedUrlCount = 0;
  if (sniff.analyzable || declared.startsWith("text/")) {
    const text = buf.toString("utf8");
    const urls = new Set(
      (text.match(/https?:\/\/[^\s"'<>)\]]+/gi) ?? []).map((u) => u.toLowerCase()),
    );
    embeddedUrlCount = urls.size;
    if (embeddedUrlCount > 0) {
      const sample = [...urls].slice(0, 2).join(", ");
      findings.push(ff(
        "file_analysis",
        `${embeddedUrlCount} web link${embeddedUrlCount === 1 ? "" : "s"} embedded in the file`,
        `Embedded links: ${sample}${embeddedUrlCount > 2 ? " and more" : ""}. A document that carries its own "next step" link is steering you somewhere — check where before you click.`,
        embeddedUrlCount >= 8 ? "high" : embeddedUrlCount >= 3 ? "medium" : "low",
        "high",
        "file-embedded-urls",
      ));
    }

    const obfuscation: { re: RegExp; title: string; obs: string; sev: Severity }[] = [
      { re: /\beval\s*\(/, title: "Dynamic code evaluation (eval)", obs: "The script calls eval() — executing text as code at runtime, the go-to move for hiding what a payload really does.", sev: "medium" },
      { re: /\batob\s*\(/, title: "Base64 decode at runtime (atob)", obs: "The script decodes base64 blobs on the fly to hide its real payload from a casual read.", sev: "medium" },
      { re: /[A-Za-z0-9+/]{80,}={0,2}/, title: "Long embedded base64 blob", obs: "A base64 run of 80+ characters was found — frequently an encoded payload, key or second-stage script.", sev: "medium" },
      { re: /\bdocument\.write\s*\(/, title: "document.write injection", obs: "Content is written straight into the page at runtime — commonly abused to inject hostile markup after loading.", sev: "low" },
      { re: /powershell\s+[^\n]{0,40}-(e|en|enc|encodedcommand)\b/i, title: "Encoded PowerShell command", obs: "A PowerShell command with an encoded switch was found — the classic way scripts hide their true instructions.", sev: "high" },
      { re: /\bcm[dD]\s+\/c\b/, title: "Shell command execution (cmd /c)", obs: "The file shells out to cmd /c to run commands — scripts that do this deserve a very close look.", sev: "medium" },
    ];
    if (ext === "js" && /^http:\/\//m.test(text)) {
      obfuscation.push({
        re: /^http:\/\//m,
        title: "Unencrypted download inside script",
        obs: "The JavaScript fetches over plain http:// — scripts that pull code from unencrypted endpoints are usually up to no good.",
        sev: "medium",
      });
    }
    for (const o of obfuscation) {
      if (o.re.test(text)) {
        obfuscationHit = true;
        findings.push(ff(
          "file_analysis", o.title, o.obs, o.sev, "medium", "file-obfuscation",
        ));
      }
    }

    // social-engineering language inside a "document"
    for (const f of analyzeMessageText(text)) {
      const dup = findings.some(
        (x) => x.independenceGroup === f.independenceGroup && x.title === f.title,
      );
      if (!dup) findings.push(f);
    }
  }

  // 6 · intel lookups: MalwareBazaar (seeded) + VirusTotal (API/mirror)
  const indicator: Indicator = { type: "file", value: sha256 };
  const intel = await checkIntelDatabases([indicator]);
  const vt = await vtCheckFileHash(sha256);
  const mbDb = intel.databases.find((d) => d.slug === "malwarebazaar");

  // VT is queried by vtCheckFileHash — drop the mirror's duplicate entry
  const databases = [
    ...intel.databases.filter((d) => d.slug !== "virustotal"),
    vt.database,
  ];
  const allFindings = [
    ...findings,
    ...intel.findings.filter((f) => f.independenceGroup !== "virustotal"),
    ...(vt.finding ? [vt.finding] : []),
  ];

  const staticReasons: string[] = [];
  if (eicarFound) staticReasons.push("EICAR signature");
  if (flaggedExt) staticReasons.push(`dangerous .${flaggedExt} extension`);
  if (DOUBLE_EXT_RE.test(name)) staticReasons.push("double extension");
  if (macroFound) staticReasons.push("Office macros");
  if (obfuscationHit) staticReasons.push("obfuscation patterns");

  const staticEngine: FileEngineResult = eicarFound
    ? { name: "ScamTracer Static AV", status: "malicious", detail: "EICAR test-file signature matched (68-byte standard pattern)" }
    : staticReasons.length > 0
      ? { name: "ScamTracer Static AV", status: "suspicious", detail: `no signature matched, but rules flagged: ${staticReasons.join(", ")}` }
      : { name: "ScamTracer Static AV", status: "clean", detail: "no static signatures matched in the rule set" };

  const vtEngine: FileEngineResult = {
    name: "VirusTotal", status: vt.engineStatus, detail: vt.detail,
  };

  const mbEngine: FileEngineResult = {
    name: "MalwareBazaar",
    status: mbDb?.status === "hit" ? "malicious" : mbDb?.status === "error" ? "suspicious" : "clean",
    detail: mbDb?.detail ?? "hash not present in the MalwareBazaar corpus",
  };

  const mbHit = intel.findings.some(
    (f) => f.independenceGroup === "malwarebazaar",
  );

  const category = eicarFound
    ? "EICAR-Test-File"
    : mbHit
      ? mbDb?.detail?.replace(/^listed:\s*/i, "") ?? "known malware sample"
      : vt.detectedName;

  const fileReport: FileReport = {
    name,
    size: file.size,
    mime: declared || sniff.mime,
    sha256,
    category: category ?? null,
    engines: [staticEngine, vtEngine, mbEngine],
  };

  checks.push({
    name: "Intel database cross-check (hash feeds)",
    status: "ok",
    detail: `MalwareBazaar: ${mbDb?.status ?? "error"} · VirusTotal: ${vt.engineStatus}`,
    ms: (mbDb?.latencyMs ?? 0) + vt.database.latencyMs,
  });

  // 7 · verdict: confirmed malware beats everything else
  const confirmedMalicious =
    eicarFound || mbHit || vt.engineStatus === "malicious";

  const corr = correlate(allFindings, checks, "file", { malicious: confirmedMalicious });
  let { verdict, severity, confidence } = corr;

  // macro / dangerous extension / obfuscation → at least suspicious
  if (
    !confirmedMalicious &&
    (macroFound || flaggedExt || obfuscationHit || DOUBLE_EXT_RE.test(name)) &&
    (verdict === "no_known_threat" || verdict === "inconclusive")
  ) {
    verdict = "suspicious";
    severity = allFindings.some((f) => f.severity === "high" || f.severity === "critical")
      ? "high"
      : "medium";
    confidence = confidence === "low" ? "medium" : confidence;
  }

  const riskScore = computeRiskScore(verdict, severity, confidence, allFindings);
  const categories = computeCategories(allFindings, "file", fileReport);
  const inputPreview = `${name} · ${formatSize(file.size)}`;

  const result = await finalizeCase({
    channel,
    inputType: "file",
    inputPreview,
    verdict,
    severity,
    confidence,
    riskScore,
    categories,
    findings: allFindings,
    indicators: [indicator],
    checks,
    databases,
    file: fileReport,
    ...(lang ? { lang } : {}),
    t0,
  });

  return { ok: true, case: result };
}
