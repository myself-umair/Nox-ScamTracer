import { NextResponse } from "next/server";
import { db } from "@/lib/db";
import { ensureSchema } from "@/lib/db-ensure";
import { ensureIntelSeeded, FEED_ORDER } from "@/lib/engine/seed";
import type { InputType, Severity, Verdict } from "@/lib/engine/types";
import { clientIp, rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// Aggregated telemetry changes only when a scan lands — cache the whole
// answer for 30s so dashboard refreshes don't hammer SQLite. The cache
// is process-local and cold-starts empty; that's honest for a demo of
// real data.
const CACHE_TTL_MS = 30_000;
let cache: { at: number; body: unknown } | null = null;

const VERDICT_ORDER: Verdict[] = [
  "malicious",
  "likely_scam",
  "suspicious",
  "no_known_threat",
  "inconclusive",
];

export async function GET(req: Request) {
  const rl = rateLimit(`stats:${clientIp(req.headers.get("x-forwarded-for"), req.headers.get("x-real-ip"))}`, 120, 60_000);
  if (rl.limited) {
    return NextResponse.json({ ok: false, message: "Too many requests." }, { status: 429 });
  }

  if (cache && Date.now() - cache.at < CACHE_TTL_MS) {
    return NextResponse.json(cache.body);
  }

  try {
    // telemetry tables on a fresh remote database — bootstrap first
    await ensureSchema();
    await ensureIntelSeeded();

    const since = new Date(Date.now() - 13 * 24 * 60 * 60 * 1000);
    since.setUTCHours(0, 0, 0, 0);

    const [totalScans, threats, verdictRows, feedRows, recentRows, dailyRows] =
      await Promise.all([
        db.scanCase.count(),
        db.scanCase.count({ where: { verdict: { in: ["malicious", "likely_scam"] } } }),
        db.scanCase.groupBy({ by: ["verdict"], _count: { verdict: true } }),
        db.threatFeed.findMany(),
        db.scanCase.findMany({
          orderBy: { createdAt: "desc" },
          take: 8,
          select: {
            token: true, inputType: true, inputPreview: true,
            verdict: true, severity: true, riskScore: true, createdAt: true,
          },
        }),
        db.scanCase.findMany({
          where: { createdAt: { gte: since } },
          select: { verdict: true, createdAt: true },
        }),
      ]);

    const verdictCounts = new Map<string, number>(
      verdictRows.map((r) => [r.verdict, r._count.verdict]),
    );

    // daily buckets: last 14 days, zero-filled, oldest first, "Mar 12"
    const byDay = new Map<string, { scans: number; threats: number }>();
    for (const row of dailyRows) {
      const key = row.createdAt.toISOString().slice(0, 10);
      const bucket = byDay.get(key) ?? { scans: 0, threats: 0 };
      bucket.scans += 1;
      if (row.verdict === "malicious" || row.verdict === "likely_scam") bucket.threats += 1;
      byDay.set(key, bucket);
    }
    const daily: { date: string; scans: number; threats: number }[] = [];
    const now = new Date();
    for (let i = 13; i >= 0; i--) {
      const d = new Date(
        Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i),
      );
      const key = d.toISOString().slice(0, 10);
      const bucket = byDay.get(key);
      daily.push({
        date: d.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" }),
        scans: bucket?.scans ?? 0,
        threats: bucket?.threats ?? 0,
      });
    }

    const orderIndex = new Map(FEED_ORDER.map((f, i) => [f.slug, i]));
    const vtLive = Boolean(process.env.VT_API_KEY?.trim());
    const feeds = feedRows
      .slice()
      .sort((a, b) => (orderIndex.get(a.slug) ?? 99) - (orderIndex.get(b.slug) ?? 99))
      .map((f) => ({
        slug: f.slug,
        name: f.name,
        kind: f.kind,
        // F02 · records = the TRUE local mirror row count (seeded), and
        // the status says what the source actually IS: "mirror" for the
        // seeded datasets, "live" for VirusTotal only while a real API
        // key is configured.
        records: f.records,
        status: f.slug === "virustotal" ? (vtLive ? "live" : "mirror") : f.status,
        // F18 · seededAt = when the local mirror was seeded (never a
        // live-sync timestamp — nothing syncs at runtime)
        seededAt: f.seededAt.toISOString(),
      }));

    const recent = recentRows.map((r) => ({
      token: r.token,
      inputType: r.inputType as InputType,
      inputPreview: r.inputPreview,
      verdict: r.verdict as Verdict,
      severity: r.severity as Severity,
      riskScore: r.riskScore ?? 0,
      createdAt: r.createdAt.toISOString(),
    }));

    const body = {
      ok: true,
      totalScans,
      threatsCaught: threats,
      verdicts: VERDICT_ORDER.map((v) => ({
        verdict: v,
        count: verdictCounts.get(v) ?? 0,
      })),
      feeds,
      recent,
      daily,
    };
    cache = { at: Date.now(), body };
    return NextResponse.json(body);
  } catch (e) {
    console.error("[api/stats] failed", e);
    return NextResponse.json({ ok: false }, { status: 500 });
  }
}
