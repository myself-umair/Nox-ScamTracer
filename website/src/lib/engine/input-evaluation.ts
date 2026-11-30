// ── ScamTracer · Input Evaluation Engine ─────────────────────────
// Deterministic intake: detect what the user sent, extract indicators,
// decide whether investigation can proceed. This module NEVER decides
// whether something is malicious — only whether it's investigable.

import type { EvaluationOutcome, Indicator, InputType } from "./types";

const MAX_TEXT = 4000;

/**
 * The engine's hard input limit. Longer submissions are TRUNCATED (and
 * the case file says so explicitly) instead of rejected — a long pasted
 * bank notification must never come back as an unrelated refusal, and
 * the user is always told exactly how much was analyzed.
 */
export const MAX_INPUT_CHARS = MAX_TEXT;

/** Shared truncation helper — evaluateInput and runInvestigation both
 * analyze the exact same clipped text. */
export function truncateForAnalysis(raw: string): {
  text: string;
  truncated: boolean;
  originalLength: number;
} {
  const text = raw.trim();
  return {
    text: text.slice(0, MAX_TEXT),
    truncated: text.length > MAX_TEXT,
    originalLength: text.length,
  };
}

// pattern sources — instantiated fresh per call (no shared /g state)
const URL_SRC =
  String.raw`\b((?:https?:\/\/|www\.)[^\s<>"')\]]+)` +
  String.raw`|\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,24}(?::\d{1,5})?(?:\/[^\s<>"')\]]*)?)`;

const IPV4_SRC = String.raw`\b((?:\d{1,3}\.){3}\d{1,3})\b`;
const SHA256_SRC = String.raw`\b([a-f0-9]{64})\b`;
const PHONE_SRC = String.raw`(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{2,4}\)?[\s-]?)?\d{3,4}[\s-]?\d{4}\b`;

const reUrl = () => new RegExp(URL_SRC, "gi");
const reIpv4 = () => new RegExp(IPV4_SRC, "g");
const reSha256 = () => new RegExp(SHA256_SRC, "gi");
const rePhone = () => new RegExp(PHONE_SRC, "g");

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
  "shorturl.at", "rebrand.ly", "tiny.cc", "bit.do", "goo.gl",
  "ow.ly", "buff.ly", "shorte.st", "clck.ru", "vgd.io", "s.id",
]);

function ipv4Valid(ip: string): boolean {
  const parts = ip.split(".");
  return (
    parts.length === 4 &&
    parts.every((p) => {
      const n = Number(p);
      return /^\d{1,3}$/.test(p) && n >= 0 && n <= 255 && !(p.length > 1 && p[0] === "0");
    })
  );
}

function isPrivateIp(ip: string): boolean {
  const [a, b] = ip.split(".").map(Number);
  return (
    a === 10 ||
    a === 127 ||
    a === 0 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    a >= 224
  );
}

export function extractHostFromUrl(raw: string): string | null {
  try {
    const withProto = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
    const u = new URL(withProto);
    return u.hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function registeredDomain(host: string): string {
  // naive eTLD+1 for common two-part public suffixes
  const twoPart = new Set([
    "co.uk", "com.pk", "com.au", "co.in", "com.br", "co.jp", "com.tr",
    "com.mx", "co.za", "com.ng", "org.uk", "ac.uk", "gov.uk", "edu.pk",
    "net.pk", "org.pk", "gov.pk", "com.sa", "com.eg",
  ]);
  const parts = host.split(".");
  if (parts.length >= 3) {
    const last2 = parts.slice(-2).join(".");
    if (twoPart.has(last2)) return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

/** Deterministic classification + indicator extraction. */
export function evaluateInput(raw: string): EvaluationOutcome {
  const { text, truncated, originalLength } = truncateForAnalysis(raw);

  if (!text) {
    return {
      status: "rejected", inputType: null, indicators: [],
      reason:
        "Nothing to investigate. Nox checks links, messages, phone numbers, IP addresses and file hashes.",
      reasonCode: "EMPTY_INPUT",
    };
  }

  // over the limit → the text below is the clipped portion; accepted
  // outcomes carry truncated/originalLength so the case file can say so
  const clip = truncated ? { truncated, originalLength } : {};

  const single = text.replace(/\s+/g, "");

  // 1 — bare SHA-256 hash
  if (/^[a-f0-9]{64}$/i.test(single)) {
    return accepted("hash", [{ type: "hash", value: single.toLowerCase() }], "SHA256_HASH", clip);
  }

  // 2 — bare IPv4
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(single) && ipv4Valid(single)) {
    if (isPrivateIp(single)) {
      return {
        status: "rejected", inputType: null, indicators: [],
        reason:
          `${single} is a private/internal address — nothing on the public internet to investigate.`,
        reasonCode: "PRIVATE_IP",
      };
    }
    return accepted("ip", [{ type: "ip", value: single }], "PUBLIC_IPV4", clip);
  }

  // 3 — single URL / domain (with optional path), no spaces
  if (!/\s/.test(text)) {
    const m = reUrl().exec(text);
    if (m && m[0] === text) {
      const host = extractHostFromUrl(text);
      if (host && ipv4Valid(host)) {
        const isUrl = /^https?:\/\//i.test(text) || text.includes("/");
        return accepted(
          isUrl ? "url" : "ip",
          [{ type: isUrl ? "url" : "ip", value: text }],
          isUrl ? "URL_WITH_IP_HOST" : "PUBLIC_IPV4",
          clip,
        );
      }
      if (host && host.includes(".")) {
        const isUrl = /^https?:\/\//i.test(text) || /[/?#]/.test(text);
        return accepted(
          isUrl ? "url" : "domain",
          [{ type: isUrl ? "url" : "domain", value: text }],
          isUrl ? "SINGLE_URL" : "SINGLE_DOMAIN",
          clip,
        );
      }
    }
  }

  // 4 — bare phone number (short, digit-heavy, no URL/dots)
  const looksPhone =
    /^\+?[\d\s\-()]{7,16}$/.test(text) && (text.match(/\d/g) || []).length >= 7;
  if (looksPhone && !text.includes(".")) {
    const digits = text.replace(/\D/g, "");
    return accepted("phone", [{ type: "phone", value: digits, display: text }], "PHONE_NUMBER", clip);
  }

  // 5 — free-form message: extract every supported indicator inside
  const indicators: Indicator[] = [];
  const seen = new Set<string>();

  const pushInd = (ind: Indicator) => {
    const key = `${ind.type}:${ind.value.toLowerCase()}`;
    if (!seen.has(key)) {
      seen.add(key);
      indicators.push(ind);
    }
  };

  let m: RegExpExecArray | null;
  const urlRe = reUrl();
  while ((m = urlRe.exec(text)) !== null && indicators.length < 8) {
    const val = m[0].replace(/[.,;:!)]+$/, "");
    const host = extractHostFromUrl(val);
    if (!host || !host.includes(".")) continue;
    if (ipv4Valid(host)) pushInd({ type: "ip", value: host });
    else
      pushInd({
        type: /^https?:\/\//i.test(val) || val.includes("/") ? "url" : "domain",
        value: val,
      });
  }
  const shaRe = reSha256();
  while ((m = shaRe.exec(text)) !== null && indicators.length < 8) {
    pushInd({ type: "hash", value: m[1].toLowerCase() });
  }
  if (indicators.length === 0) {
    const phoneRe = rePhone();
    while ((m = phoneRe.exec(text)) !== null && indicators.length < 4) {
      const digits = m[0].replace(/\D/g, "");
      if (digits.length >= 10 && digits.length <= 13)
        pushInd({ type: "phone", value: digits, display: m[0] });
    }
  }

  if (indicators.length > 0) {
    return accepted("message", indicators, "MESSAGE_WITH_INDICATORS", clip);
  }

  // 6 — plain message with no extractable indicators
  const words = text.split(/\s+/).length;
  if (words <= 3 && text.length <= 30) {
    return {
      status: "rejected", inputType: null, indicators: [],
      reason:
        `Nox couldn't find anything to investigate in "${text.slice(0, 30)}". Forward a link, message, number, IP or file hash.`,
      reasonCode: "NO_INDICATORS_SHORT",
    };
  }

  // a longer text with scam language is still analyzable as a message
  return accepted("message", [{ type: "message", value: text }], "MESSAGE_TEXT_ONLY", clip);
}

function accepted(
  inputType: InputType,
  indicators: Indicator[],
  reasonCode: string,
  clip: { truncated?: boolean; originalLength?: number } = {},
): EvaluationOutcome {
  return { status: "accepted", inputType, indicators, reason: "", reasonCode, ...clip };
}

export { SHORTENERS, isPrivateIp, ipv4Valid };
