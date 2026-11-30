"use client";

import { useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Link2Icon,
  GlobeIcon,
  PhoneIcon,
  FileWarningIcon,
  NetworkIcon,
  MessageSquareIcon,
  DatabaseIcon,
  ActivityIcon,
  ShieldAlertIcon,
  FileTextIcon,
  RefreshCwIcon,
} from "lucide-react";
import type { InputType, Severity, Verdict } from "@/lib/engine/types";
import { VERDICT_LABEL } from "@/lib/engine/types";
import { caseRef } from "@/lib/case-ref";
import { relTime } from "@/lib/format";
import { CountUp, INPUT_TYPE_META, SectionHeading, VERDICT_STYLE } from "./kit";
import { ReportDialog } from "./report-dialog";

interface StatsResponse {
  ok: boolean;
  totalScans: number;
  threatsCaught: number;
  verdicts: { verdict: Verdict; count: number }[];
  feeds: {
    slug: string;
    name: string;
    kind: string;
    records: number;
    status: string;
    seededAt: string;
  }[];
  recent: {
    token: string;
    inputType: InputType;
    inputPreview: string;
    verdict: Verdict;
    severity: Severity;
    riskScore: number;
    createdAt: string;
  }[];
  daily: { date: string; scans: number; threats: number }[];
}

interface StatusResponse {
  ok: boolean;
  database: {
    mode: string;
    persistent: boolean;
    reachable: boolean;
    latencyMs: number;
    caseCount: number | null;
    error: string | null;
  };
  ai: {
    provider: string;
    configured: boolean;
    active: string | null;
    providers: {
      id: string;
      label: string;
      configured: boolean;
      state: string; // ok | degraded | unreachable | unconfigured
      reason: string | null;
    }[];
  };
  virustotal: { configured: boolean; mode: string };
  whatsappCloud: { configured: boolean; mode: string };
  runtime: { node: string; env: string | null; region: string | null };
}

const VERDICT_COLOR: Record<Verdict, string> = {
  malicious: "#ff3b30",
  likely_scam: "#ff6a3d",
  suspicious: "#ffb224",
  no_known_threat: "#34d399",
  inconclusive: "#94a3b8",
};

function compact(n: number): string {
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(1)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

// ── chart tooltips ─────────────────────────────────────────────
// Recharts' default tooltip renders dark-grey text on the dark card
// background — unreadable. These custom cards give every hover a
// readable heading, a color-matched legend dot and light values.
interface TipRow {
  name?: string | number;
  value?: number | string;
  color?: string;
  payload?: { fill?: string; name?: string | number; value?: number | string };
}

interface TipProps {
  active?: boolean;
  payload?: TipRow[];
  label?: string | number;
}

function TipCard({ heading, children }: { heading: string; children: React.ReactNode }) {
  return (
    <div className="min-w-[10.5rem] rounded-xl border border-white/[0.12] bg-nox-850/95 px-4 py-3 shadow-[0_18px_50px_-12px_rgba(0,0,0,0.9)] backdrop-blur-md">
      <p className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-glow-400">
        {heading}
      </p>
      <div className="mt-2 space-y-1.5">{children}</div>
    </div>
  );
}

// AreaChart hover — heading is the day, rows are SCANS / THREATS
function ActivityTooltip({ active, payload, label }: TipProps) {
  if (!active || !payload?.length) return null;
  return (
    <TipCard heading={`Case volume · ${label}`}>
      {payload.map((p, i) => (
        <p
          key={i}
          className="flex items-center gap-2 font-mono text-[11.5px] text-nox-300"
        >
          <span
            className="size-2 shrink-0 rounded-sm"
            style={{ background: p.color }}
            aria-hidden
          />
          {String(p.name).toUpperCase()}
          <span className="ml-auto font-bold tabular-nums text-nox-100">
            {p.value}
          </span>
        </p>
      ))}
    </TipCard>
  );
}

// Pie hover — heading is the verdict itself, row shows count + share.
// `payload` only contains the hovered row, so the donut total is passed
// in explicitly from the stats response.
function VerdictTooltip({
  active,
  payload,
  total = 0,
}: TipProps & { total?: number }) {
  if (!active || !payload?.length) return null;
  const row = payload[0];
  const name = String(row.payload?.name ?? row.name ?? "");
  const value = Number(row.payload?.value ?? row.value ?? 0);
  const share = total > 0 ? Math.round((value / total) * 100) : 0;
  return (
    <TipCard heading={name}>
      <p className="flex items-center gap-2 font-mono text-[11.5px] text-nox-300">
        <span
          className="size-2 shrink-0 rounded-sm"
          style={{ background: row.payload?.fill ?? row.color }}
          aria-hidden
        />
        CASES
        <span className="ml-auto font-bold tabular-nums text-nox-100">
          {value} · {share}%
        </span>
      </p>
    </TipCard>
  );
}

function feedIcon(kind: string) {
  switch (kind) {
    case "url":
      return Link2Icon;
    case "domain":
      return GlobeIcon;
    case "phone":
      return PhoneIcon;
    case "file_hash":
      return FileWarningIcon;
    case "network":
      return NetworkIcon;
    default:
      return MessageSquareIcon;
  }
}

const LIVE_SOURCES = [
  { name: "Google DNS", detail: "DoH resolution" },
  { name: "RDAP Registry", detail: "domain age" },
  { name: "ipwho.is", detail: "ASN + geo" },
];

export function WarRoom() {
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [error, setError] = useState(false);
  const [report, setReport] = useState<{ html: string; token: string } | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [status, setStatus] = useState<StatusResponse | null>(null);

  // F10 · every dashboard fetch is bounded — a hanging request can no
  // longer leave a silent spinner (or silent nothing) on the wall.
  function fetchWithTimeout(url: string, ms: number): Promise<Response> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), ms);
    return fetch(url, { signal: ctrl.signal }).finally(() => clearTimeout(timer));
  }

  useEffect(() => {
    let alive = true;
    fetchWithTimeout("/api/stats", 12_000)
      .then((r) => r.json())
      .then((d: StatsResponse) => {
        if (alive && d.ok) setStats(d);
        else if (alive) setError(true);
      })
      .catch(() => alive && setError(true));
    fetchWithTimeout("/api/status", 12_000)
      .then((r) => r.json())
      .then((d: StatusResponse) => {
        if (alive && d.ok) setStatus(d);
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  async function openReport(token: string) {
    setReportError(null);
    try {
      const res = await fetchWithTimeout(`/api/report/${token}`, 30_000);
      const data = (await res.json()) as { ok: boolean; html?: string; message?: string };
      if (data.ok && data.html) {
        setReport({ html: data.html, token });
      } else {
        // F10 · report actions give clear feedback instead of failing
        // silently — the message comes from the API, phrased for humans.
        setReportError(data.message ?? "The case report could not be loaded.");
      }
    } catch {
      setReportError("The report request timed out or the connection dropped. Try again.");
    }
  }

  const donut = stats
    ? stats.verdicts.filter((v) => v.count > 0).map((v) => ({
        name: VERDICT_LABEL[v.verdict],
        value: v.count,
        color: VERDICT_COLOR[v.verdict],
      }))
    : [];
  const cleanRate =
    stats && stats.totalScans > 0
      ? Math.round(
          ((stats.totalScans - stats.threatsCaught) / stats.totalScans) * 100,
        )
      : 100;
  // honest empty state: no cases on file yet → charts would render flat
  // zero lines that look like data; say so instead of decorating
  const hasCases = (stats?.totalScans ?? 0) > 0;
  const anyRecentActivity = (stats?.daily ?? []).some((d) => d.scans > 0);

  // runtime self-check — what the engine is ACTUALLY running on right
  // now (provider keys, database persistence). Green = live, amber =
  // working with a documented limitation, red = down.
  const systems = status
    ? [
        {
          icon: DatabaseIcon,
          label: "DATABASE",
          value:
            status.database.mode === "turso"
              ? `turso · ${status.database.latencyMs}ms`
              : status.database.mode === "sqlite-local"
                ? "local sqlite file"
                : "not configured",
          state: !status.database.reachable
            ? ("down" as const)
            : status.database.persistent
              ? ("ok" as const)
              : ("warn" as const),
          note: !status.database.reachable
            ? (status.database.error ?? "unreachable")
            : status.database.persistent
              ? `persistent · ${status.database.caseCount ?? 0} cases on file`
              : "ephemeral on serverless — data resets per instance",
        },
        {
          icon: ActivityIcon,
          label: "AI PROVIDER",
          value: (() => {
            const provs = status.ai.providers;
            const configured = provs.filter((p) => p.configured);
            if (!configured.length) return "ai off";
            if (status.ai.active) {
              const serving = provs.find((p) => p.id === status.ai.active);
              return serving ? serving.label : "failover";
            }
            return `auto · ${configured.length} provider${configured.length > 1 ? "s" : ""}`;
          })(),
          state: (() => {
            const provs = status.ai.providers;
            const configured = provs.filter((p) => p.configured);
            if (!configured.length) return "warn" as const;
            const serving = provs.find((p) => p.id === status.ai.active);
            if (serving) {
              return serving.state === "ok"
                ? ("ok" as const)
                : serving.state === "unreachable"
                  ? ("down" as const)
                  : ("warn" as const);
            }
            // configured but no successful AI turn yet — honest standby
            return "warn" as const;
          })(),
          note: (() => {
            const provs = status.ai.providers;
            const configured = provs.filter((p) => p.configured);
            if (!configured.length) {
              return "no provider key — deterministic fallbacks answer";
            }
            const trouble = provs.filter(
              (p) => p.configured && (p.state === "degraded" || p.state === "unreachable"),
            );
            if (trouble.length) {
              return trouble
                .map((p) => `${p.label} ${p.state}${p.reason ? ` — ${p.reason}` : ""}`)
                .join(" · ");
            }
            if (!status.ai.active) {
              return `standby — health updates with real traffic · chain: ${configured
                .map((p) => p.label)
                .join(" → ")}`;
            }
            return `serving · chain: ${configured.map((p) => p.label).join(" → ")}`;
          })(),
        },
        {
          icon: GlobeIcon,
          label: "VIRUSTOTAL",
          value: status.virustotal.mode,
          state: status.virustotal.configured
            ? ("ok" as const)
            : ("warn" as const),
          note: status.virustotal.configured
            ? "VT_API_KEY active — live URL/hash lookups"
            : "VT_API_KEY not set — cached intel mirror only",
        },
        {
          icon: MessageSquareIcon,
          label: "WHATSAPP CLOUD",
          value: status.whatsappCloud.mode,
          state: status.whatsappCloud.configured
            ? ("ok" as const)
            : ("warn" as const),
          note: status.whatsappCloud.configured
            ? "Meta Cloud API credentials loaded"
            : "WHATSAPP_* not set — dev-mode logging",
        },
      ]
    : null;
  const SYSTEM_STATE = {
    ok: {
      dot: "bg-verdict-clean",
      ring: "ring-verdict-clean/25",
      text: "text-verdict-clean",
      glow: "bg-verdict-clean/10 text-verdict-clean",
    },
    warn: {
      dot: "bg-verdict-suspicious",
      ring: "ring-verdict-suspicious/25",
      text: "text-verdict-suspicious",
      glow: "bg-verdict-suspicious/10 text-verdict-suspicious",
    },
    down: {
      dot: "bg-verdict-scam",
      ring: "ring-verdict-scam/25",
      text: "text-verdict-scam",
      glow: "bg-verdict-scam/10 text-verdict-scam",
    },
  } as const;

  return (
    <section
      id="warroom"
      className="relative mx-auto w-full max-w-6xl scroll-mt-20 px-5 py-24 sm:py-28"
    >
      <div className="flex flex-wrap items-end justify-between gap-6">
        <SectionHeading
          kicker="THE WAR ROOM"
          title={
            <>
              Every case, <span className="text-glow-500">on the board.</span>
            </>
          }
          sub="Real engine telemetry — feeds on retainer, scan history and verdict distribution, straight from the case files. Refreshes on page load."
        />
        <p className="flex items-center gap-2 font-mono text-[10px] tracking-[0.16em] text-nox-500">
          <ActivityIcon className="size-3.5 text-glow-500/70" aria-hidden />
          {stats ? "TELEMETRY SYNCED" : "SYNCING…"}
        </p>
      </div>

      {/* runtime self-check strip — always visible, even when telemetry
          is down, so the deployment tells you what is actually wrong */}
      {systems ? (
        <div className="mt-6 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {systems.map((s) => {
            const st = SYSTEM_STATE[s.state];
            return (
              <div
                key={s.label}
                className="flex items-center gap-3.5 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-3.5"
              >
                <span
                  className={`grid size-9 shrink-0 place-items-center rounded-lg ring-1 ${st.glow} ${st.ring}`}
                >
                  <s.icon className="size-4" aria-hidden />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <p className="font-mono text-[9px] tracking-[0.18em] text-nox-500">
                      {s.label}
                    </p>
                    <span
                      className={`size-1.5 shrink-0 rounded-full ${st.dot}`}
                      aria-hidden
                    />
                  </div>
                  <p
                    className={`truncate font-mono text-[12px] font-semibold ${st.text}`}
                  >
                    {s.value}
                  </p>
                  <p
                    className="truncate text-[10.5px] leading-snug text-nox-500"
                    title={s.note}
                  >
                    {s.note}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      ) : null}

      {error ? (
        <div className="card-hairline mt-10 rounded-2xl p-10 text-center text-nox-400">
          <p>Telemetry is offline. Refresh the page to reconnect.</p>
          {status && !status.database.reachable ? (
            <p className="mx-auto mt-3 max-w-md break-words font-mono text-[10px] leading-relaxed text-nox-500">
              database [{status.database.mode}] unreachable:{" "}
              {status.database.error ?? "unknown error"}
            </p>
          ) : null}
          <p className="mt-3 font-mono text-[10px] tracking-wide text-nox-500">
            full self-check: GET /api/status
          </p>
        </div>
      ) : !stats ? (
        <div className="card-hairline mt-10 grid animate-pulse gap-4 rounded-2xl p-8 sm:grid-cols-4">
          {[...Array(4)].map((_, i) => (
            <div key={i} className="h-24 rounded-xl bg-nox-800/60" />
          ))}
        </div>
      ) : (
        <div className="mt-10 space-y-5">
          {/* stat tiles */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              {
                icon: DatabaseIcon,
                label: "DATABASES ON RETAINER",
                node: <CountUp to={stats.feeds.length + 3} className="tabular-nums" />,
                sub: `${stats.feeds.length} intel feeds (mirror snapshot) + 3 live network sources`,
              },
              {
                icon: ActivityIcon,
                label: "CASES INVESTIGATED",
                node: <CountUp to={stats.totalScans} className="tabular-nums" />,
                sub: "web console + WhatsApp bot combined",
              },
              {
                icon: ShieldAlertIcon,
                label: "THREATS CAUGHT",
                node: <CountUp to={stats.threatsCaught} className="tabular-nums text-verdict-scam" />,
                sub: "malicious + likely scam verdicts",
              },
              {
                icon: ShieldAlertIcon,
                label: "CLEAN PASS RATE",
                node: <CountUp to={cleanRate} suffix="%" className="tabular-nums text-verdict-clean" />,
                sub: "artifacts with no known threat",
              },
            ].map((t) => (
              <div key={t.label} className="card-hairline rounded-2xl p-5">
                <div className="flex items-center justify-between">
                  <p className="font-mono text-[9px] tracking-[0.18em] text-nox-500">
                    {t.label}
                  </p>
                  <t.icon className="size-4 text-glow-500/70" aria-hidden />
                </div>
                <p className="mt-3 font-display text-[38px] font-extrabold leading-none text-nox-100">
                  {t.node}
                </p>
                <p className="mt-2 text-[11.5px] leading-snug text-nox-500">{t.sub}</p>
              </div>
            ))}
          </div>

          {/* charts */}
          {hasCases ? (
            <div className="grid gap-5 lg:grid-cols-[1.5fr_1fr]">
              <div className="card-hairline rounded-2xl p-6">
                <div className="flex items-center justify-between">
                  <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
                    INVESTIGATION ACTIVITY · 14 DAYS
                  </p>
                  <div className="flex items-center gap-4 font-mono text-[9.5px] tracking-wide">
                    <span className="flex items-center gap-1.5 text-nox-400">
                      <span className="size-2 rounded-sm bg-glow-500" aria-hidden />
                      SCANS
                    </span>
                    <span className="flex items-center gap-1.5 text-nox-400">
                      <span className="size-2 rounded-sm bg-verdict-scam" aria-hidden />
                      THREATS
                    </span>
                  </div>
                </div>
                <div className="mt-4 h-[240px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={stats.daily} margin={{ top: 8, right: 10, bottom: 0, left: -22 }}>
                      <defs>
                        <linearGradient id="gScans" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#ffb224" stopOpacity={0.32} />
                          <stop offset="100%" stopColor="#ffb224" stopOpacity={0.02} />
                        </linearGradient>
                        <linearGradient id="gThreats" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#ff6a3d" stopOpacity={0.35} />
                          <stop offset="100%" stopColor="#ff6a3d" stopOpacity={0.02} />
                        </linearGradient>
                      </defs>
                      <XAxis
                        dataKey="date"
                        tick={{ fill: "#6e6e7c", fontSize: 10, fontFamily: "var(--font-mono)" }}
                        axisLine={{ stroke: "#26262f" }}
                        tickLine={false}
                        minTickGap={28}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fill: "#6e6e7c", fontSize: 10, fontFamily: "var(--font-mono)" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        cursor={{ stroke: "#383845" }}
                        content={<ActivityTooltip />}
                      />
                      <Area
                        type="monotone"
                        dataKey="scans"
                        name="Scans"
                        stroke="#ffb224"
                        strokeWidth={2}
                        fill="url(#gScans)"
                        isAnimationActive
                        animationDuration={900}
                      />
                      <Area
                        type="monotone"
                        dataKey="threats"
                        name="Threats"
                        stroke="#ff6a3d"
                        strokeWidth={2}
                        fill="url(#gThreats)"
                        isAnimationActive
                        animationDuration={900}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
                <p className="mt-2 text-[10.5px] leading-snug text-nox-500">
                  {anyRecentActivity
                    ? "Actual case volume per day (UTC), counted from the case database — every point is a real stored investigation."
                    : "No investigations in the last 14 days — the chart fills in as real cases land. Older history still counts toward the totals above."}
                </p>
              </div>

              <div className="card-hairline rounded-2xl p-6">
                <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
                  VERDICT DISTRIBUTION
                </p>
                <div className="relative mt-2 h-[240px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={donut}
                        dataKey="value"
                        nameKey="name"
                        innerRadius="62%"
                        outerRadius="86%"
                        paddingAngle={3}
                        strokeWidth={0}
                        isAnimationActive
                        animationDuration={900}
                      >
                        {donut.map((d) => (
                          <Cell key={d.name} fill={d.color} />
                        ))}
                      </Pie>
                      <Tooltip
                        content={<VerdictTooltip total={stats?.totalScans ?? 0} />}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                    <span className="font-display text-[34px] font-extrabold leading-none text-nox-100 tabular-nums">
                      {stats.totalScans}
                    </span>
                    <span className="mt-1 font-mono text-[8.5px] tracking-[0.2em] text-nox-500">
                      TOTAL CASES
                    </span>
                  </div>
                </div>
                <ul className="mt-1 space-y-1.5">
                  {stats.verdicts.map((v) => (
                    <li
                      key={v.verdict}
                      className="flex items-center justify-between gap-3 font-mono text-[9.5px] tracking-wide text-nox-300"
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <span
                          className="size-2 shrink-0 rounded-sm"
                          style={{ background: VERDICT_COLOR[v.verdict] }}
                          aria-hidden
                        />
                        <span className="truncate">{VERDICT_LABEL[v.verdict]}</span>
                      </span>
                      <span className="shrink-0 text-nox-200 tabular-nums">{v.count}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ) : (
            <div className="card-hairline grid gap-4 rounded-2xl p-8 text-center sm:grid-cols-2">
              <p className="font-display text-lg font-bold text-nox-200">
                No case files yet
              </p>
              <p className="text-[13px] leading-relaxed text-nox-400">
                Run the first investigation in the console — verdicts, risk
                scores, activity charts and the case list on this board are
                all rendered from real stored investigations, never seeded
                placeholders.
              </p>
            </div>
          )}

          {/* intel grid */}
          <div className="card-hairline rounded-2xl p-6 sm:p-7">
            <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
              INTEL GRID · EVERY SCAN CROSSES THESE
            </p>
            <p className="mt-1.5 text-[11px] leading-snug text-nox-500">
              Feed record counts below are the local mirror snapshot shipped
              with the engine; the three network sources at the end are
              queried live on every URL/domain investigation.
            </p>
            <div className="mt-4 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
              {stats.feeds.map((f) => {
                const Icon = feedIcon(f.kind);
                // F02 · honest source status: "live" = real API (VT with
                // key), "mirror" = seeded local dataset. Green only for
                // genuinely live sources; mirrors show a neutral label.
                const live = f.status === "live";
                return (
                  <div
                    key={f.slug}
                    className="group flex items-center gap-3.5 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-3.5 transition hover:border-glow-500/30 hover:bg-nox-850"
                  >
                    <span className="grid size-10 shrink-0 place-items-center rounded-lg bg-glow-500/10 text-glow-500 ring-1 ring-glow-500/25 transition group-hover:bg-glow-500/15">
                      <Icon className="size-4.5" aria-hidden />
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-[13.5px] font-semibold text-nox-100">{f.name}</p>
                      <p className="font-mono text-[10px] text-nox-500">
                        {compact(f.records)} local entries · {f.kind.replace("_", " ")}
                      </p>
                    </div>
                    <span
                      className={`flex shrink-0 items-center gap-1.5 font-mono text-[8.5px] tracking-[0.14em] ${live ? "text-verdict-clean" : "text-nox-400"}`}
                      title={`source status: ${f.status} · seeded ${new Date(f.seededAt).toLocaleDateString()}`}
                    >
                      <span
                        className={`size-1.5 rounded-full ${live ? "live-dot ok bg-verdict-clean" : "bg-nox-600"}`}
                        aria-hidden
                      />
                      {live ? "LIVE" : "MIRROR"}
                    </span>
                  </div>
                );
              })}
              {LIVE_SOURCES.map((s) => (
                <div
                  key={s.name}
                  className="group flex items-center gap-3.5 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-3.5 transition hover:border-glow-500/30 hover:bg-nox-850"
                >
                  <span className="grid size-10 shrink-0 place-items-center rounded-lg bg-cobalt-500/10 text-cobalt-300 ring-1 ring-cobalt-500/25 transition group-hover:bg-cobalt-500/15">
                    <NetworkIcon className="size-4.5" aria-hidden />
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[13.5px] font-semibold text-nox-100">{s.name}</p>
                    <p className="font-mono text-[10px] text-nox-500">{s.detail}</p>
                  </div>
                  <span className="flex shrink-0 items-center gap-1.5 font-mono text-[8.5px] tracking-[0.14em] text-verdict-clean">
                    <span className="live-dot ok size-1.5 rounded-full bg-verdict-clean" aria-hidden />
                    LIVE
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* recent cases */}
          <div className="card-hairline rounded-2xl p-6 sm:p-7">
            <div className="flex items-center justify-between">
              <p className="font-mono text-[10.5px] font-semibold tracking-[0.2em] text-nox-400">
                RECENT CASE FILES
              </p>
              <span className="flex items-center gap-1.5 font-mono text-[9.5px] tracking-[0.14em] text-nox-500">
                <RefreshCwIcon className="size-3" aria-hidden />
                REFRESHES ON PAGE LOAD
              </span>
            </div>
            <p className="mt-1.5 text-[11px] leading-snug text-nox-500">
              Newest results from the case database — every row is a real
              stored investigation (engine test runs included), shown with
              its submission time. Click a row to open its full case file.
            </p>
            {stats.recent.length === 0 ? (
              <p className="mt-5 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-6 text-center text-[13.5px] text-nox-400">
                No cases yet — run the first investigation in the console above.
              </p>
            ) : (
              <div className="mt-4 max-h-[22rem] space-y-2 overflow-y-auto pr-1">
                {stats.recent.map((c) => {
                  const style = VERDICT_STYLE[c.verdict];
                  return (
                    <button
                      key={c.token}
                      type="button"
                      onClick={() => void openReport(c.token)}
                      className="flex w-full flex-wrap items-center gap-x-4 gap-y-1 rounded-xl border border-nox-700/60 bg-nox-850/50 px-4 py-3 text-left transition hover:border-glow-500/30 hover:bg-nox-850"
                    >
                      <span className="hidden shrink-0 font-mono text-[10.5px] text-glow-400 sm:block">
                        {caseRef(c.token)}
                      </span>
                      <span
                        className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[8.5px] font-bold tracking-[0.1em] ${style.border} ${style.bg} ${style.text}`}
                      >
                        {INPUT_TYPE_META[c.inputType].label}
                      </span>
                      <span className="min-w-0 flex-1 basis-40 truncate text-[13px] text-nox-300">
                        {c.inputPreview}
                      </span>
                      <span className="hidden h-1.5 w-20 shrink-0 overflow-hidden rounded-full bg-nox-700 md:block">
                        <span
                          className="block h-full rounded-full"
                          style={{
                            width: `${c.riskScore}%`,
                            background: VERDICT_COLOR[c.verdict],
                          }}
                        />
                      </span>
                      <span
                        className={`shrink-0 font-mono text-[11px] font-bold tabular-nums ${style.text}`}
                      >
                        {c.riskScore}
                      </span>
                      <span className="shrink-0 font-mono text-[9px] text-nox-500">
                        {relTime(c.createdAt)}
                      </span>
                      <span className="hidden shrink-0 items-center gap-1 font-mono text-[9px] text-nox-500 lg:flex">
                        <FileTextIcon className="size-3" aria-hidden />
                        REPORT
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* F10 · report fetch failures get visible, human feedback */}
      {reportError && !report && (
        <div
          role="alert"
          className="mx-auto mb-4 flex max-w-2xl items-center gap-3 rounded-2xl border border-verdict-suspicious/40 bg-verdict-suspicious/10 px-5 py-4"
        >
          <FileTextIcon className="size-5 shrink-0 text-verdict-suspicious" aria-hidden />
          <p className="text-sm leading-snug text-nox-200">{reportError}</p>
          <button
            type="button"
            onClick={() => setReportError(null)}
            className="ml-auto shrink-0 rounded-full border border-nox-700 px-3 py-1.5 font-mono text-[10px] tracking-[0.1em] text-nox-400 transition hover:border-nox-500 hover:text-nox-200"
          >
            DISMISS
          </button>
        </div>
      )}

      <ReportDialog
        open={!!report}
        onOpenChange={(v) => {
          if (!v) {
            setReport(null);
            setReportError(null);
          }
        }}
        html={report?.html ?? ""}
        token={report?.token ?? ""}
      />
    </section>
  );
}
