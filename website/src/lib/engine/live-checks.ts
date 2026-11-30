// ── ScamTracer · Live intelligence checks ─────────────────────────
// Real, key-free sources: Google DNS-over-HTTPS, RDAP (domain
// registration), ipwho.is (IP geo/ASN). Timeouts + honest statuses —
// a failed check is NEVER reported as clean.

import type { Check, Finding, Severity } from "./types";
import { extractHostFromUrl, ipv4Valid } from "./input-evaluation";

let seq = 0;
const now = () => new Date().toISOString();
function finding(
  type: Finding["type"],
  title: string,
  observation: string,
  source: string,
  severity: Severity,
  confidence: Finding["confidence"],
  independenceGroup: string,
): Finding {
  return {
    id: `lf-${++seq}-${Date.now().toString(36)}`,
    type, title, observation, source, severity, confidence,
    independenceGroup, observedAt: now(),
  };
}

async function fetchJson(url: string, ms = 4500): Promise<unknown | null> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { accept: "application/json" },
      cache: "no-store",
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

// ── DNS (Google DoH) ─────────────────────────────────────────────
interface DohAnswer { name: string; type: number; data: string }

export async function checkDns(
  host: string,
): Promise<{ findings: Finding[]; check: Check; ip?: string }> {
  const t0 = Date.now();
  // F07 · A + MX resolved in parallel — one round-trip window instead of
  // two sequential ones (the MX answer is simply discarded on NXDOMAIN)
  const [aData, mx] = await Promise.all([
    fetchJson(
      `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
    ) as { Status?: number; Answer?: DohAnswer[] } | null,
    fetchJson(
      `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=MX`,
    ) as { Answer?: DohAnswer[] } | null,
  ]);
  const data = aData;

  if (!data) {
    return {
      findings: [],
      check: { name: "DNS records (Google DoH)", status: "unavailable", ms: Date.now() - t0 },
    };
  }

  const answers = data.Answer ?? [];
  const aRecords = answers.filter((a) => a.type === 1);

  if (aRecords.length === 0) {
    return {
      findings: [
        finding(
          "dns", "Domain does not resolve",
          `"${host}" currently has no A record — the site is offline, parked, or the name is a typo. A dead domain cannot be trusted just because it harms no one.`,
          "Google DNS (DoH)", "low", "high", "dns-a",
        ),
      ],
      check: {
        name: "DNS records (Google DoH)", status: "ok",
        detail: "no A record", ms: Date.now() - t0,
      },
    };
  }

  // MX (mail infrastructure) — the quick secondary signal, already
  // resolved above in the same round-trip window

  return {
    ip: aRecords[0].data,
    findings: [
      finding(
        "dns", "Domain is live",
        `"${host}" resolves to ${aRecords.map((a) => a.data).slice(0, 2).join(", ")}${mx?.Answer?.length ? " and has mail (MX) records" : " with no mail records"}.`,
        "Google DNS (DoH)", "info", "high", "dns-a",
      ),
    ],
    check: {
      name: "DNS records (Google DoH)", status: "ok",
      detail: `${aRecords.length} A record(s)`, ms: Date.now() - t0,
    },
  };
}

// ── RDAP (domain registration) ───────────────────────────────────
export async function checkRdap(
  domain: string,
): Promise<{ findings: Finding[]; check: Check }> {
  const t0 = Date.now();
  const data = (await fetchJson(
    `https://rdap.org/domain/${encodeURIComponent(domain)}`,
    6000,
  )) as { events?: { eventAction: string; eventDate: string }[] } | null;

  if (!data || !data.events) {
    return {
      findings: [],
      check: {
        name: "Domain registration (RDAP)", status: "not_checked",
        detail: "no RDAP data for this TLD", ms: Date.now() - t0,
      },
    };
  }

  const reg = data.events.find((e) => e.eventAction === "registration");
  if (!reg) {
    return {
      findings: [],
      check: { name: "Domain registration (RDAP)", status: "not_checked", ms: Date.now() - t0 },
    };
  }

  const ageDays = Math.floor((Date.now() - new Date(reg.eventDate).getTime()) / 86400000);
  const ageText =
    ageDays < 1 ? "less than a day ago" :
    ageDays < 30 ? `${ageDays} day${ageDays === 1 ? "" : "s"} ago` :
    ageDays < 365 ? `${Math.floor(ageDays / 30)} months ago` :
    `${Math.floor(ageDays / 365)} years ago`;

  let severity: Severity = "info";
  let title = `Domain registered ${ageText}`;
  let observation = `Registration record: ${new Date(reg.eventDate).toUTCString()}.`;
  if (ageDays < 30) {
    severity = "high";
    title = `Domain registered only ${ageText}`;
    observation = `Registered ${new Date(reg.eventDate).toUTCString()}. Scam campaigns burn through fresh domains — anything this young asking for logins or money deserves extreme suspicion.`;
  } else if (ageDays < 90) {
    severity = "medium";
    observation = `Registered ${new Date(reg.eventDate).toUTCString()} — still within the window where many phishing domains live and die.`;
  }

  return {
    findings: [
      finding("rdap", title, observation, "RDAP (registry data)", severity, "high", "rdap-age"),
    ],
    check: {
      name: "Domain registration (RDAP)", status: "ok",
      detail: `${ageDays} days old`, ms: Date.now() - t0,
    },
  };
}

// ── IP intelligence (ipwho.is) ───────────────────────────────────
export async function checkIpIntel(
  ip: string,
): Promise<{ findings: Finding[]; check: Check }> {
  const t0 = Date.now();
  const data = (await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`)) as {
    success?: boolean; country?: string; city?: string;
    connection?: { asn?: number; org?: string; isp?: string };
  } | null;

  if (!data || data.success === false) {
    return {
      findings: [],
      check: { name: "IP intelligence (ipwho.is)", status: "unavailable", ms: Date.now() - t0 },
    };
  }

  const org = data.connection?.org || data.connection?.isp || "unknown network";
  const place = [data.city, data.country].filter(Boolean).join(", ");

  return {
    findings: [
      finding(
        "ip_intel", `Hosted in ${place || "unknown location"}`,
        `${ip} belongs to ${org}${data.connection?.asn ? ` (AS${data.connection.asn})` : ""}. Approximate network location — never a person's address.`,
        "ipwho.is", "info", "high", "ip-intel",
      ),
    ],
    check: {
      name: "IP intelligence (ipwho.is)", status: "ok",
      detail: org, ms: Date.now() - t0,
    },
  };
}

/** Run the right live checks for a resolved host. */
export async function runLiveChecksForIndicator(
  type: string,
  value: string,
): Promise<{ findings: Finding[]; checks: Check[] }> {
  const findings: Finding[] = [];
  const checks: Check[] = [];

  if (type === "ip" && ipv4Valid(value)) {
    const r = await checkIpIntel(value);
    findings.push(...r.findings); checks.push(r.check);
    return { findings, checks };
  }

  const host = type === "url" || type === "domain" ? extractHostFromUrl(value) : null;
  if (!host) return { findings, checks };

  if (ipv4Valid(host)) {
    const r = await checkIpIntel(host);
    findings.push(...r.findings); checks.push(r.check);
    return { findings, checks };
  }

  const [dns, rdap] = await Promise.all([
    checkDns(host),
    checkRdap(host),
  ]);
  findings.push(...dns.findings, ...rdap.findings);
  checks.push(dns.check, rdap.check);

  if (dns.ip) {
    const ipr = await checkIpIntel(dns.ip);
    findings.push(...ipr.findings); checks.push(ipr.check);
  }

  return { findings, checks };
}
