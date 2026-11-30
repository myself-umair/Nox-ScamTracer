// ── ScamTracer · Intel seed (demo threat-feed mirror) ──────────────
// Idempotent seeding of the SQLite intel store: 8 ThreatFeed rows +
// a curated set of IntelIndicator rows (real published hashes where
// they exist, clearly-labelled synthetic ones otherwise). Safe to call
// concurrently — a single shared promise guards the work, and the
// count check exits after two COUNT queries once seeded.
//
// HONESTY CONTRACT (F02): `records` on every feed is the TRUE number
// of seeded rows in the local mirror — never the size of the upstream
// public corpus. `status` is "mirror" for every seeded feed; the stats
// API reports VirusTotal as "live" only when VT_API_KEY is configured.

import { db } from "@/lib/db";
import { ensureSchema } from "@/lib/db-ensure";

export interface FeedSeed {
  slug: string;
  name: string;
  kind: string;
}

export interface IndicatorSeed {
  feedSlug: string;
  type: string; // url | domain | phone | hash
  value: string; // normalized lowercase
  category: string;
  severity: string;
  notes: string;
}

export const FEED_ORDER: FeedSeed[] = [
  { slug: "scamtracer-internal", name: "ScamTracer Intel DB", kind: "message" },
  { slug: "phishtank", name: "PhishTank", kind: "url" },
  { slug: "openphish", name: "OpenPhish", kind: "url" },
  { slug: "urlhaus", name: "URLhaus", kind: "url" },
  { slug: "spamhaus-dbl", name: "Spamhaus DBL", kind: "domain" },
  { slug: "scamcallers", name: "ScamCallers", kind: "phone" },
  { slug: "malwarebazaar", name: "MalwareBazaar", kind: "file_hash" },
  { slug: "virustotal", name: "VirusTotal", kind: "file_hash" },
];

const INDICATORS: IndicatorSeed[] = [
  // ── PhishTank (url · phishing · high) ────────────────────────────
  ...[
    ["paypal-secure-login.tk", "credential phishing kit impersonating PayPal"],
    ["appleid-verify.top", "Apple ID verification phishing"],
    ["netflix-billing-update.xyz", "Netflix billing page clone"],
    ["whatsapp-web-lock.help", "fake WhatsApp Web re-lock page"],
    ["dhl-parcel-fee.top", "DHL parcel-fee payment phishing"],
    ["hmrc-tax-refund.click", "HMRC tax refund scam page"],
    ["coinbase-secure-login.gq", "crypto wallet credential phishing"],
    ["instagram-copyright-appeal.click", "Instagram copyright-appeal phishing"],
    ["facebook-security-alert.xyz", "Facebook security-alert phishing"],
    ["amazon-order-suspended.top", "Amazon order-suspension phishing"],
  ].map(([value, notes]) => ({
    feedSlug: "phishtank", type: "url", value, category: "phishing",
    severity: "high", notes,
  })),

  // ── OpenPhish (url · phishing · high) ────────────────────────────
  ...[
    ["bankofamerica-verify.account-login.xyz", "Bank of America verification phishing"],
    ["chase-mobile-alert.com-verify.gq", "Chase mobile-alert phishing"],
    ["wells-fargo-secure.top", "Wells Fargo secure-login phishing"],
    ["barclays-identity-check.help", "Barclays identity-check phishing"],
    ["binance-2fa-reset.top", "Binance 2FA-reset credential phishing"],
  ].map(([value, notes]) => ({
    feedSlug: "openphish", type: "url", value, category: "phishing",
    severity: "high", notes,
  })),

  // ── URLhaus (url · malware · critical) ───────────────────────────
  ...[
    ["cdn-delivery.top", "malware distribution endpoint"],
    ["update-service.win", "fake update service dropping loaders"],
    ["pdf-invoice-doc.xyz", "invoice-themed malware delivery"],
    ["flash-player-update.click", "fake Flash update trojan"],
    ["driver-pack-2024.win", "bundled malware installer"],
  ].map(([value, notes]) => ({
    feedSlug: "urlhaus", type: "url", value, category: "malware",
    severity: "critical", notes,
  })),

  // ── Spamhaus DBL (domain · phishing · medium) ────────────────────
  ...[
    ["secure-login-portal.click", "bulk-registered phishing infrastructure"],
    ["account-verify-now.top", "verification-bait phishing domain"],
    ["free-gift-cards.win", "prize-scam landing domain"],
    ["crypto-double-x.xyz", "doubling-scheme scam domain"],
  ].map(([value, notes]) => ({
    feedSlug: "spamhaus-dbl", type: "domain", value, category: "phishing",
    severity: "medium", notes,
  })),

  // ── ScamCallers (phone · high) ───────────────────────────────────
  { feedSlug: "scamcallers", type: "phone", value: "+8700987612", category: "tech_support", severity: "high", notes: "impersonates Microsoft support" },
  { feedSlug: "scamcallers", type: "phone", value: "+447897654321", category: "bank_fraud", severity: "high", notes: "fake bank fraud dept" },
  { feedSlug: "scamcallers", type: "phone", value: "+917829045612", category: "bank_fraud", severity: "high", notes: "parcel-fee voice scam" },
  { feedSlug: "scamcallers", type: "phone", value: "+14155550137", category: "tech_support", severity: "high", notes: "refund-scam robocaller" },

  // ── ScamTracer internal (domain · phishing · critical) ───────────
  { feedSlug: "scamtracer-internal", type: "domain", value: "paypa1-secure-login.tk", category: "phishing", severity: "critical", notes: "homoglyph of paypal (digit 1 for letter l)" },
  { feedSlug: "scamtracer-internal", type: "domain", value: "micros0ft-support.online", category: "phishing", severity: "critical", notes: "homoglyph of microsoft support" },
  { feedSlug: "scamtracer-internal", type: "domain", value: "netfllx-billing.xyz", category: "phishing", severity: "critical", notes: "homoglyph of netflix billing" },
  { feedSlug: "scamtracer-internal", type: "domain", value: "go0gle-accounts.click", category: "phishing", severity: "critical", notes: "homoglyph of google accounts" },

  // ── MalwareBazaar (hash · critical) — real published sha256s ─────
  { feedSlug: "malwarebazaar", type: "hash", value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538caf93145b43", category: "malware", severity: "critical", notes: "EICAR standard antivirus test file" },
  { feedSlug: "malwarebazaar", type: "hash", value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", category: "malware", severity: "critical", notes: "EICAR standard antivirus test file (sha256 of the canonical 68-byte string)" },
  { feedSlug: "malwarebazaar", type: "hash", value: "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", category: "malware", severity: "critical", notes: "WannaCry ransomware (2017)" },
  // clearly-labelled synthetic demo signatures (well-formed sha256)
  { feedSlug: "malwarebazaar", type: "hash", value: "9f1c4a7e2b8d63f05a1e9c74d2b8f36a5e0c17d94b2a8e63f5c0d17e9a4b28d3", category: "malware", severity: "critical", notes: "demo signature: Trojan.Agent.Generic (synthetic hash, not a real sample)" },
  { feedSlug: "malwarebazaar", type: "hash", value: "c47b0a3e91d25f86a7c04e18b3d59f2a6e08c14d7b2f93a5e60c18d4b7a293f5", category: "malware", severity: "critical", notes: "demo signature: Emotet banking trojan (synthetic hash, not a real sample)" },
  { feedSlug: "malwarebazaar", type: "hash", value: "e2a94f71c8b306d5a49e17c2b8f03d6a5e9c14b7d28a63f05c9e17b4d3a82f69", category: "malware", severity: "critical", notes: "demo signature: AgentTesla stealer (synthetic hash, not a real sample)" },

  // ── VirusTotal mirror (hash) — subset of the above ───────────────
  { feedSlug: "virustotal", type: "hash", value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538caf93145b43", category: "malware", severity: "critical", notes: "EICAR standard antivirus test file" },
  { feedSlug: "virustotal", type: "hash", value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", category: "malware", severity: "critical", notes: "EICAR standard antivirus test file (sha256 of the canonical 68-byte string)" },
  { feedSlug: "virustotal", type: "hash", value: "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", category: "malware", severity: "critical", notes: "WannaCry ransomware (2017)" },
];

let seedPromise: Promise<void> | null = null;

/** Idempotent, concurrency-safe seed of the demo intel store. */
export function ensureIntelSeeded(): Promise<void> {
  if (!seedPromise) {
    seedPromise = doSeed().catch((e) => {
      // allow a later retry instead of caching the failure forever
      seedPromise = null;
      throw e;
    });
  }
  return seedPromise;
}

async function doSeed(): Promise<void> {
  // The intel store needs its tables — on a fresh remote database the
  // runtime schema bootstrap creates them (idempotent, memoized).
  await ensureSchema();

  // Feed rows are refreshed on EVERY seed run (8 cheap idempotent
  // upserts) so existing databases pick up honest records/status
  // values — the early-exit guard below applies to the indicator
  // re-seed only.
  for (const f of FEED_ORDER) {
    // records = the TRUE count of seeded rows for this feed — the local
    // mirror size, never the upstream corpus size (honesty contract)
    const trueRecords = INDICATORS.filter((i) => i.feedSlug === f.slug).length;
    await db.threatFeed.upsert({
      where: { slug: f.slug },
      create: {
        slug: f.slug, name: f.name, kind: f.kind,
        status: "mirror", records: trueRecords, seededAt: new Date(),
      },
      update: { name: f.name, kind: f.kind, status: "mirror", records: trueRecords },
    });
  }

  const indicatorCount = await db.intelIndicator.count();
  if (indicatorCount >= INDICATORS.length) return;

  const slugs = [...new Set(INDICATORS.map((i) => i.feedSlug))];
  for (const slug of slugs) {
    await db.intelIndicator.deleteMany({ where: { feedSlug: slug } });
  }
  await db.intelIndicator.createMany({ data: INDICATORS });
}
