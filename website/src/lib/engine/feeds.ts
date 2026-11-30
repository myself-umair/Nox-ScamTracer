// ── ScamTracer · Intel database cross-check ────────────────────────
// Queries the seeded SQLite intel store ("multiple databases"): one
// DatabaseCheck per queried feed with real measured latency, plus a
// reputation Finding per hit. A failed lookup is NEVER reported clean.

import { db } from "@/lib/db";
import type {
  DatabaseCheck, DatabaseKind, Finding, Indicator, Severity,
} from "./types";
import { extractHostFromUrl } from "./input-evaluation";

let seq = 0;
const now = () => new Date().toISOString();

export interface IntelResult {
  databases: DatabaseCheck[];
  findings: Finding[];
}

// feeds queried per indicator class
const NET_FEEDS = ["phishtank", "openphish", "urlhaus", "spamhaus-dbl", "scamtracer-internal"];
const PHONE_FEEDS = ["scamtracer-internal", "scamcallers"];
const HASH_FEEDS = ["malwarebazaar", "virustotal"];

interface IntelRow {
  type: string;
  value: string;
  category: string;
  severity: string;
  notes: string;
}

interface Hit {
  row: IntelRow;
  indicator: Indicator;
  display: string;
}

/** Normalize a phone-ish value to digits, remembering a leading +. */
function phoneDigits(v: string): string {
  const trimmed = v.trim();
  const hasPlus = trimmed.startsWith("+");
  const digits = trimmed.replace(/\D/g, "");
  return hasPlus ? `+${digits}` : digits;
}

/** 9-10 digit suffix match so formatting variants of the same number hit. */
function phoneMatches(a: string, b: string): boolean {
  const da = a.replace(/\D/g, "");
  const db_ = b.replace(/\D/g, "");
  if (da === db_ && da.length > 0) return true;
  if (da.length < 9 || db_.length < 9) return false;
  if (da.slice(-10) === db_.slice(-10)) return true;
  return da.slice(-9) === db_.slice(-9);
}

/** Host-based match of a url/domain indicator against a feed value. */
function hostMatches(indicatorValue: string, feedValue: string): string | null {
  const host = extractHostFromUrl(indicatorValue);
  if (!host) return null;
  const raw = indicatorValue.toLowerCase();
  if (host === feedValue) return host;
  if (host.endsWith(`.${feedValue}`)) return host;
  if (raw.startsWith(`http://${feedValue}`)) return host;
  return null;
}

const isHashValue = (v: string) => /^[a-f0-9]{64}$/.test(v.toLowerCase());

/**
 * Cross-check every supported indicator against the seeded intel feeds.
 * Each queried feed produces exactly ONE DatabaseCheck (status hit/clean,
 * real measured latencyMs, records from the feed row); hits also emit a
 * reputation Finding whose independenceGroup is the feed slug.
 */
export async function checkIntelDatabases(
  indicators: Indicator[],
): Promise<IntelResult> {
  const nets = indicators.filter((i) => i.type === "url" || i.type === "domain");
  const phones = indicators.filter((i) => i.type === "phone");
  const hashes = indicators.filter(
    (i) => (i.type === "hash" || i.type === "file") && isHashValue(i.value),
  );

  const feedSet = new Set<string>();
  if (nets.length > 0) NET_FEEDS.forEach((f) => feedSet.add(f));
  if (phones.length > 0) PHONE_FEEDS.forEach((f) => feedSet.add(f));
  if (hashes.length > 0) HASH_FEEDS.forEach((f) => feedSet.add(f));
  if (feedSet.size === 0) return { databases: [], findings: [] };

  const databases: DatabaseCheck[] = [];
  const findings: Finding[] = [];

  for (const slug of feedSet) {
    const t0 = Date.now();
    try {
      const [rows, feed] = await Promise.all([
        db.intelIndicator.findMany({ where: { feedSlug: slug } }),
        db.threatFeed.findUnique({ where: { slug } }),
      ]);
      const latencyMs = Date.now() - t0;

      const hits: Hit[] = [];
      const seenValues = new Set<string>();
      for (const row of rows) {
        if (seenValues.has(row.value)) continue;
        if (row.type === "url" || row.type === "domain") {
          for (const ind of nets) {
            const host = hostMatches(ind.value, row.value);
            if (host) {
              hits.push({ row, indicator: ind, display: host });
              seenValues.add(row.value);
              break;
            }
          }
        } else if (row.type === "phone") {
          for (const ind of phones) {
            if (phoneMatches(ind.value, row.value)) {
              hits.push({ row, indicator: ind, display: ind.display ?? `+${ind.value}` });
              seenValues.add(row.value);
              break;
            }
          }
        } else if (row.type === "hash") {
          for (const ind of hashes) {
            if (ind.value.toLowerCase() === row.value) {
              hits.push({ row, indicator: ind, display: row.value.slice(0, 12) + "…" });
              seenValues.add(row.value);
              break;
            }
          }
        }
      }

      const name = feed?.name ?? slug;
      const kind = (feed?.kind ?? "message") as DatabaseKind;
      const checkedCount = nets.length + phones.length + hashes.length;

      if (hits.length > 0) {
        const detail =
          checkedCount > 1
            ? hits
                .slice(0, 3)
                .map(
                  (h) =>
                    `${h.display}: listed: ${h.row.category}${h.row.notes ? ` — ${h.row.notes}` : ""}`,
                )
                .join("; ")
            : `listed: ${hits[0].row.category}${hits[0].row.notes ? ` — ${hits[0].row.notes}` : ""}`;
        databases.push({
          slug, name, kind, status: "hit", latencyMs, detail,
          records: feed?.records,
        });
        for (const h of hits) {
          findings.push({
            id: `if-${++seq}-${Date.now().toString(36)}`,
            type: "reputation",
            title: `Listed on ${name}`,
            observation: `${h.display} is listed on ${name} — ${h.row.category}${h.row.notes ? ` (${h.row.notes})` : ""}.`,
            source: name,
            severity: (h.row.severity as Severity) ?? "high",
            confidence: "high",
            independenceGroup: slug,
            observedAt: now(),
          });
        }
      } else {
        databases.push({
          slug, name, kind, status: "clean", latencyMs,
          detail: "no matching records", records: feed?.records,
        });
      }
    } catch (e) {
      console.error(`[feeds] lookup on ${slug} failed`, e);
      databases.push({
        slug, name: slug, kind: "message", status: "error",
        latencyMs: Date.now() - t0,
        detail: "lookup failed — not reported as clean",
      });
    }
  }

  return { databases, findings };
}
