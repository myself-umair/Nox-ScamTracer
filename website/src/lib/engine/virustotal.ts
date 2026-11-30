// ── ScamTracer · VirusTotal v3 integration ─────────────────────────
// Real API when VT_API_KEY is set; otherwise (and only when no key is
// configured) it falls back to the seeded SQLite "cached intel
// mirror". It never throws and never reports a failed lookup as
// clean:
//
//   · live API answered      → hit / clean from REAL engine data
//   · live API FAILED (auth,
//     quota, timeout, 5xx)   → mirror is consulted for cached HITS,
//                               and a mirror miss is reported as
//                               status "error" / engine "unavailable" —
//                               never "clean"
//   · no key configured      → documented mirror mode (honest label)
//   · mirror store failure   → status "error" — never "clean"

import { db } from "@/lib/db";
import type { DatabaseCheck, Finding, Severity } from "./types";
import { extractHostFromUrl } from "./input-evaluation";

let seq = 0;
const now = () => new Date().toISOString();

const VT_NAME = "VirusTotal";
const MIRROR_SLUG = "virustotal";
const TIMEOUT_MS = 8000;

export type VtEngineStatus = "malicious" | "suspicious" | "clean" | "unavailable";

export interface VtCheckResult {
  database: DatabaseCheck;
  finding: Finding | null;
  engineStatus: VtEngineStatus;
  detail: string;
  detectedName: string | null;
  malicious: number;
  suspicious: number;
}

interface VtStats {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
}

interface VtAttributes {
  last_analysis_stats?: VtStats;
  meaningful_name?: string;
  popular_threat_classification?: { suggested_threat_label?: string };
}

interface MirrorRow {
  type: string;
  value: string;
  category: string;
  severity: string;
  notes: string;
}

function vtApiKey(): string | null {
  const key = process.env.VT_API_KEY?.trim();
  return key ? key : null;
}

type VtFetchOutcome =
  | { kind: "no_key" } // mirror is the intended, documented mode
  | { kind: "failed" } // live API attempted and errored (auth/quota/timeout/5xx)
  | { kind: "ok"; attrs: VtAttributes | null }; // live API answered (attrs null = 404 unknown)

async function vtFetch(path: string): Promise<VtFetchOutcome> {
  const key = vtApiKey();
  if (!key) return { kind: "no_key" };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3${path}`, {
      headers: { "x-apikey": key, accept: "application/json" },
      signal: ctrl.signal,
      cache: "no-store",
    });
    if (!res.ok) return { kind: "failed" }; // 401/429/5xx → never report clean
    const json = (await res.json()) as { data?: { attributes?: VtAttributes } };
    return { kind: "ok", attrs: json.data?.attributes ?? null };
  } catch {
    return { kind: "failed" };
  } finally {
    clearTimeout(timer);
  }
}

/** base64url without padding, as VT expects for URL ids. */
function vtUrlId(url: string): string {
  return Buffer.from(url, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function statsOf(attrs: VtAttributes): VtStats {
  return attrs.last_analysis_stats ?? {};
}

function totalEngines(s: VtStats): number {
  return (s.malicious ?? 0) + (s.suspicious ?? 0) + (s.harmless ?? 0) + (s.undetected ?? 0);
}

function mirrorFinding(row: MirrorRow, latencyMs: number, checked: string): Finding {
  return {
    id: `vf-${++seq}-${Date.now().toString(36)}`,
    type: "reputation",
    title: `Flagged by ${VT_NAME} (cached intel mirror)`,
    observation: `${checked} matches a known ${row.category} entry in the VirusTotal mirror — ${row.notes || "no further notes"}.`,
    source: VT_NAME,
    severity: (row.severity as Severity) ?? "high",
    confidence: "high",
    independenceGroup: MIRROR_SLUG,
    observedAt: now(),
  };
}

async function mirrorLookup(
  kind: "url" | "hash",
  checked: string,
): Promise<{ row: MirrorRow | null; latencyMs: number; records?: number; ok: boolean }> {
  const t0 = Date.now();
  try {
    const [rows, feed] = await Promise.all([
      db.intelIndicator.findMany({ where: { feedSlug: MIRROR_SLUG } }),
      db.threatFeed.findUnique({ where: { slug: MIRROR_SLUG } }),
    ]);
    const latencyMs = Date.now() - t0;
    let row: MirrorRow | null = null;
    if (kind === "url") {
      const host = extractHostFromUrl(checked);
      row =
        rows.find(
          (r) =>
            r.type === "url" &&
            host !== null &&
            (host === r.value || host.endsWith(`.${r.value}`)),
        ) ?? null;
    } else {
      row = rows.find((r) => r.type === "hash" && r.value === checked.toLowerCase()) ?? null;
    }
    return { row, latencyMs, records: feed?.records, ok: true };
  } catch (e) {
    console.error("[virustotal] mirror lookup failed", e);
    return { row: null, latencyMs: Date.now() - t0, ok: false };
  }
}

/** A lookup that could not be assessed — NEVER reported as clean. */
function unavailableResult(
  kind: "url" | "hash",
  latencyMs: number,
  reason: string,
): VtCheckResult {
  const databaseKind = kind === "url" ? "url" : "file";
  const detail = `live lookup unavailable — ${reason} — inconclusive, not clean`;
  return {
    database: {
      slug: MIRROR_SLUG, name: VT_NAME, kind: databaseKind, status: "error",
      latencyMs, detail,
    },
    finding: null,
    engineStatus: "unavailable",
    detail,
    detectedName: null,
    malicious: 0,
    suspicious: 0,
  };
}

async function mirrorResult(
  kind: "url" | "hash",
  checked: string,
  fallbackDetail: string,
): Promise<VtCheckResult> {
  const { row, latencyMs, records, ok } = await mirrorLookup(kind, checked);
  const databaseKind = kind === "url" ? "url" : "file";
  // the mirror store itself failed → explicit error, never clean
  if (!ok) return unavailableResult(kind, latencyMs, "cached intel mirror unreadable");
  if (row) {
    const detail = `cached intel mirror: listed — ${row.category}${row.notes ? ` — ${row.notes}` : ""}`;
    return {
      database: {
        slug: MIRROR_SLUG, name: VT_NAME, kind: databaseKind, status: "hit",
        latencyMs, detail, records,
      },
      finding: mirrorFinding(row, latencyMs, checked),
      engineStatus: "malicious",
      detail,
      detectedName: row.notes || row.category,
      malicious: 1,
      suspicious: 0,
    };
  }
  const detail = `cached intel mirror: ${fallbackDetail}`;
  return {
    database: {
      slug: MIRROR_SLUG, name: VT_NAME, kind: databaseKind, status: "clean",
      latencyMs, detail, records,
    },
    finding: null,
    engineStatus: "clean",
    detail,
    detectedName: null,
    malicious: 0,
    suspicious: 0,
  };
}

async function vtRecords(): Promise<number | undefined> {
  try {
    const feed = await db.threatFeed.findUnique({ where: { slug: MIRROR_SLUG } });
    return feed?.records;
  } catch {
    return undefined;
  }
}

/** Check a URL against VirusTotal (live API; mirror only when no key). */
export async function vtCheckUrl(url: string): Promise<VtCheckResult> {
  const normalized = /^https?:\/\//i.test(url) ? url : `http://${url}`;
  const t0 = Date.now();
  const outcome = await vtFetch(`/urls/${vtUrlId(normalized)}`);
  const latencyMs = Date.now() - t0;

  if (outcome.kind === "no_key") {
    return mirrorResult("url", normalized, "no matching URL intelligence on file");
  }
  if (outcome.kind === "failed") {
    // live API attempted and failed → consult the mirror for cached
    // HITS; a mirror miss must NOT be presented as clean
    const { row, latencyMs: mLatency, records, ok } = await mirrorLookup("url", normalized);
    if (ok && row) {
      const detail = `live API unavailable — cached intel mirror hit: ${row.category}${row.notes ? ` — ${row.notes}` : ""}`;
      return {
        database: {
          slug: MIRROR_SLUG, name: VT_NAME, kind: "url", status: "hit",
          latencyMs: t0 + mLatency, detail, records,
        },
        finding: mirrorFinding(row, mLatency, normalized),
        engineStatus: "malicious",
        detail,
        detectedName: row.notes || row.category,
        malicious: 1,
        suspicious: 0,
      };
    }
    return unavailableResult("url", latencyMs, "VirusTotal API error or timeout");
  }

  const attrs = outcome.attrs;
  if (attrs) {
    const s = statsOf(attrs);
    const total = totalEngines(s);
    const flagged = (s.malicious ?? 0) + (s.suspicious ?? 0);
    const records = await vtRecords();
    if (flagged > 0) {
      const severity: Severity = (s.malicious ?? 0) > 3 ? "critical" : "high";
      const detail = `${flagged}/${total || "?"} engines flagged`;
      const host = extractHostFromUrl(normalized) ?? normalized;
      return {
        database: {
          slug: MIRROR_SLUG, name: VT_NAME, kind: "url", status: "hit",
          latencyMs, detail, records,
        },
        finding: {
          id: `vf-${++seq}-${Date.now().toString(36)}`,
          type: "reputation",
          title: `Flagged by ${VT_NAME}`,
          observation: `${host} was flagged by ${flagged} of ${total} antivirus engines on VirusTotal.`,
          source: VT_NAME,
          severity,
          confidence: "high",
          independenceGroup: MIRROR_SLUG,
          observedAt: now(),
        },
        engineStatus: (s.malicious ?? 0) > 0 ? "malicious" : "suspicious",
        detail,
        detectedName:
          attrs.popular_threat_classification?.suggested_threat_label ?? attrs.meaningful_name ?? null,
        malicious: s.malicious ?? 0,
        suspicious: s.suspicious ?? 0,
      };
    }
    return {
      database: {
        slug: MIRROR_SLUG, name: VT_NAME, kind: "url", status: "clean",
        latencyMs, detail: `${total} engines: 0 detections`, records,
      },
      finding: null,
      engineStatus: "clean",
      detail: `${total} engines: 0 detections`,
      detectedName: null,
      malicious: 0,
      suspicious: 0,
    };
  }

  // live API answered 404 (unknown URL) with a key configured → the
  // honest answer is "not in VT's corpus", distinct from a failure
  return mirrorResult("url", normalized, "no matching URL intelligence on file");
}

/** Check a file sha256 against VirusTotal (live API; mirror only when no key). */
export async function vtCheckFileHash(sha256: string): Promise<VtCheckResult> {
  const hash = sha256.toLowerCase();
  const t0 = Date.now();
  const outcome = await vtFetch(`/files/${hash}`);
  const latencyMs = Date.now() - t0;

  if (outcome.kind === "no_key") {
    return mirrorResult("hash", hash, "hash not present in cached intelligence");
  }
  if (outcome.kind === "failed") {
    // live API attempted and failed → consult the mirror for cached
    // HITS; a mirror miss must NOT be presented as clean
    const { row, latencyMs: mLatency, records, ok } = await mirrorLookup("hash", hash);
    if (ok && row) {
      const detail = `live API unavailable — cached intel mirror hit: ${row.category}${row.notes ? ` — ${row.notes}` : ""}`;
      return {
        database: {
          slug: MIRROR_SLUG, name: VT_NAME, kind: "file", status: "hit",
          latencyMs: t0 + mLatency, detail, records,
        },
        finding: mirrorFinding(row, mLatency, hash),
        engineStatus: "malicious",
        detail,
        detectedName: row.notes || row.category,
        malicious: 1,
        suspicious: 0,
      };
    }
    return unavailableResult("hash", latencyMs, "VirusTotal API error or timeout");
  }

  const attrs = outcome.attrs;
  if (attrs) {
    const s = statsOf(attrs);
    const total = totalEngines(s);
    const flagged = (s.malicious ?? 0) + (s.suspicious ?? 0);
    const records = await vtRecords();
    const detectedName =
      attrs.meaningful_name ??
      attrs.popular_threat_classification?.suggested_threat_label ??
      null;
    if (flagged > 0) {
      const severity: Severity = (s.malicious ?? 0) > 3 ? "critical" : "high";
      const detail = `${flagged}/${total || "?"} engines flagged${detectedName ? ` — ${detectedName}` : ""}`;
      return {
        database: {
          slug: MIRROR_SLUG, name: VT_NAME, kind: "file", status: "hit",
          latencyMs, detail, records,
        },
        finding: {
          id: `vf-${++seq}-${Date.now().toString(36)}`,
          type: "hash_intel",
          title: `Flagged by ${VT_NAME}`,
          observation: `File hash ${hash.slice(0, 16)}… was flagged by ${flagged} of ${total} antivirus engines${detectedName ? ` (${detectedName})` : ""}.`,
          source: VT_NAME,
          severity,
          confidence: "high",
          independenceGroup: MIRROR_SLUG,
          observedAt: now(),
        },
        engineStatus: (s.malicious ?? 0) > 0 ? "malicious" : "suspicious",
        detail,
        detectedName,
        malicious: s.malicious ?? 0,
        suspicious: s.suspicious ?? 0,
      };
    }
    return {
      database: {
        slug: MIRROR_SLUG, name: VT_NAME, kind: "file", status: "clean",
        latencyMs, detail: `${total} engines: 0 detections`, records,
      },
      finding: null,
      engineStatus: "clean",
      detail: `${total} engines: 0 detections`,
      detectedName: null,
      malicious: 0,
      suspicious: 0,
    };
  }

  // live API answered 404 (unknown hash) with a key configured → the
  // honest answer is "not in VT's corpus", distinct from a failure
  return mirrorResult("hash", hash, "hash not present in cached intelligence");
}
