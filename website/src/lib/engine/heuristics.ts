// ── ScamTracer · Deterministic heuristics ─────────────────────────
// 40+ rule-based scam signals. Every finding is a verifiable observation
// (lexical facts, patterns, structure) — never a guess about intent alone.

import type { Finding, Indicator, InputType, Severity } from "./types";
import { extractHostFromUrl, registeredDomain, SHORTENERS } from "./input-evaluation";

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
    id: `f-${++seq}-${Date.now().toString(36)}`,
    type, title, observation, source, severity, confidence,
    independenceGroup, observedAt: now(),
  };
}

// ── Brand knowledge (global + Pakistan-focused) ──────────────────
const BRANDS = [
  "paypal", "google", "whatsapp", "facebook", "instagram", "microsoft",
  "apple", "amazon", "netflix", "spotify", "linkedin", "github", "dropbox",
  "dhl", "fedex", "ups", "steampowered", "roblox", "tiktok", "telegram",
  "easypaisa", "jazzcash", "sadapay", "nayapay", "hbl", "ubl", "mcb",
  "alfalah", "meezan", "bankalhabib", "bankislami", "jsbank", "faysalbank",
  "jazz", "zong", "telenor", "ufone", "ptcl", "daraz", "foodpanda",
  "careem", "bykea", "sui gas", "lesco", "kesc", "fbr", "nadra", "psx",
];

const SUSPICIOUS_TLDS = [
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "click",
  "link", "live", "rest", "icu", "buzz", "monster", "quest", "cfd", "sbs",
  "cam", "bar", "gdn", "mom", "lol", "cyou", "fit",
];

const FREE_HOSTS = [
  "000webhostapp.com", "ddns.net", "hopto.org", "rf.gd", "glitch.me",
  "web.app", "firebaseapp.com", "herokuapp.com", "onrender.com",
  "pages.dev", "vercel.app", "netlify.app", "workers.dev", "r2.dev",
];

const CREDENTIAL_PATH =
  /(login|log-?in|sign-?in|verify|verification|secure|security|update|account|unlock|confirm|wallet|otp|password|billing|payment|authorize|validate|recover|suspend)/i;

/** trust-glue words scammers append to brands (paypal-secure, whatsapp-update) */
const BAIT_WORDS = new Set([
  "secure", "login", "verify", "verification", "account", "support",
  "team", "official", "update", "service", "center", "help", "online",
  "app", "mail", "wallet", "security", "confirm", "recovery", "info",
  "contact", "safety", "care", "alert", "verifyaccount", "supportteam",
]);

const HOMOGLYPHS: Record<string, string> = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
  "8": "b", "@": "a", "$": "s", "l": "l", "rn": "m", "vv": "w",
};

function levenshtein(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 99;
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
  return dp[a.length][b.length];
}

function normalizeHomo(s: string): string {
  let out = s.toLowerCase();
  for (const [k, v] of Object.entries(HOMOGLYPHS)) out = out.split(k).join(v);
  return out;
}

function severityFromBrandMatch(kind: "exact_root" | "lookalike" | "subdomain"): Severity {
  return kind === "exact_root" ? "critical" : kind === "lookalike" ? "high" : "medium";
}

// ── URL / domain heuristics ───────────────────────────────────────
export function analyzeUrlOrDomain(
  indicator: Indicator,
  allIndicators: Indicator[],
): Finding[] {
  const out: Finding[] = [];
  const raw = indicator.value;
  const host = extractHostFromUrl(raw);
  if (!host) return out;

  const root = registeredDomain(host);
  const labels = host.split(".");
  const rootLabel = root.split(".")[0];
  const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  const isUrl = indicator.type === "url";

  // 1 · punycode
  if (host.includes("xn--") || /[^\x00-\x7F]/.test(host)) {
    out.push(finding(
      "lexical", "Non-ASCII / punycode domain",
      `The address "${host}" uses special characters (punycode). This is a classic technique to imitate well-known brands.`,
      "ScamTracer heuristics", "high", "high", "lexical-punycode",
    ));
  }

  // 2 · brand impersonation
  if (!isIpHost) {
    const tld = root.split(".").pop() || "";
    const rootIsLegitTld = !SUSPICIOUS_TLDS.includes(tld);
    const normRoot = normalizeHomo(rootLabel);
    const nbOf = (b: string) => normalizeHomo(b.replace(/[\s-]/g, ""));

    // tokens: whole root label + hyphen parts + adjacent pairs
    const hyphenParts = rootLabel.split("-");
    const tokens = new Set<string>([normRoot]);
    for (const p of hyphenParts) {
      const np = normalizeHomo(p);
      if (np.length >= 4 && !BAIT_WORDS.has(np)) tokens.add(np);
    }
    for (let i = 0; i + 1 < hyphenParts.length; i++) {
      const np = normalizeHomo(hyphenParts[i] + hyphenParts[i + 1]);
      if (np.length >= 4 && !BAIT_WORDS.has(np)) tokens.add(np);
    }

    let matchedBrand: string | null = null;
    let matchKind: "exact_root" | "lookalike" | "concat" | null = null;

    for (const brand of BRANDS) {
      const nb = nbOf(brand);
      if (normRoot === nb) { matchedBrand = brand; matchKind = "exact_root"; break; }
      for (const tok of tokens) {
        if (tok === nb) { matchedBrand = brand; matchKind = "lookalike"; break; }
        if (tok.length >= 5 && levenshtein(tok, nb) <= 1) {
          matchedBrand = brand; matchKind = "lookalike"; break;
        }
      }
      if (matchedBrand) break;
      // concatenation bait: brand + credential word, e.g. whatsappsecure.com
      if (
        normRoot.length > nb.length &&
        normRoot.length - nb.length <= 9 &&
        normRoot.startsWith(nb) &&
        BAIT_WORDS.has(normRoot.slice(nb.length))
      ) {
        matchedBrand = brand; matchKind = "concat"; break;
      }
    }

    if (matchedBrand && matchKind === "exact_root") {
      if (rootIsLegitTld && /^https:/i.test(raw)) {
        // e.g. actual paypal.com over https — legitimate setup, context only
      } else {
        out.push(finding(
          "reputation", `Brand-like domain "${root}" on an unusual setup`,
          `The domain imitates the well-known brand "${matchedBrand}" but uses ${!rootIsLegitTld ? "a frequently-abused domain extension" : "a non-secure connection"}.`,
          "ScamTracer heuristics", "high", "medium", "brand-impersonation",
        ));
      }
    } else if (matchedBrand && (matchKind === "lookalike" || matchKind === "concat")) {
      out.push(finding(
        "reputation", `Lookalike of "${matchedBrand}" detected`,
        `"${rootLabel}" imitates "${matchedBrand}"${matchKind === "concat" ? " by gluing the brand to a trust word" : " with a near-miss spelling"} — the real ${matchedBrand} doesn't live on "${root}".`,
        "ScamTracer heuristics", "high", "high", "brand-impersonation",
      ));
    } else {
      // brand in subdomain but different root: paypal.com.verify-login.xyz
      const subPart = labels.slice(0, -root.split(".").length).join(".");
      for (const brand of BRANDS) {
        const nb = nbOf(brand);
        if (subPart && normalizeHomo(subPart.replace(/[.-]/g, "")).includes(nb)) {
          out.push(finding(
            "reputation", `"${brand}" appears in a subdomain, not the real site`,
            `The real destination is "${root}" — the "${brand}" name is just placed in front as bait.`,
            "ScamTracer heuristics", "high", "high", "brand-impersonation",
          ));
          break;
        }
      }
    }
  }

  // 3 · IP as host
  if (isIpHost && isUrl) {
    out.push(finding(
      "lexical", "Website served from a raw IP address",
      `The link points straight at ${host} instead of a named domain. Legitimate banks and shops don't do this.`,
      "ScamTracer heuristics", "high", "medium", "lexical-ip-host",
    ));
  }

  // 4 · shortener
  if (SHORTENERS.has(root)) {
    out.push(finding(
      "lexical", "Link shortener hides the destination",
      `"${raw}" uses ${root}, which conceals where you actually land until you click.`,
      "ScamTracer heuristics", "medium", "high", "lexical-shortener",
    ));
  }

  // 5 · suspicious TLD
  const tld = root.split(".").pop() || "";
  if (SUSPICIOUS_TLDS.includes(tld)) {
    out.push(finding(
      "lexical", `High-abuse domain extension (.${tld})`,
      `The ".${tld}" extension is cheap to register and discarded often by scam campaigns.`,
      "ScamTracer heuristics", "medium", "medium", "lexical-tld",
    ));
  }

  // 6 · free hosting with credential bait
  if (FREE_HOSTS.some((h) => host.endsWith(h))) {
    const bait = CREDENTIAL_PATH.test(raw);
    out.push(finding(
      "lexical", bait ? "Credential page on free hosting" : "Hosted on free web hosting",
      `"${host}" runs on a free ${host.endsWith(".workers.dev") ? "edge" : "hosting"} platform${bait ? " and the path (${raw}) smells like a login/verify trap" : ""}. Real institutions use their own infrastructure.`,
      "ScamTracer heuristics", bait ? "critical" : "medium", "medium", "lexical-free-host",
    ));
  }

  // 7 · deep subdomains / hyphen spam
  if (labels.length >= 4) {
    out.push(finding(
      "lexical", "Unusually deep subdomain chain",
      `"${host}" stacks ${labels.length} levels — a common trick to bury the real domain in noise.`,
      "ScamTracer heuristics", "low", "medium", "lexical-depth",
    ));
  }
  const hyphens = (host.match(/-/g) || []).length;
  if (hyphens >= 3) {
    out.push(finding(
      "lexical", "Hyphen-heavy domain name",
      `"${host}" contains ${hyphens} hyphens — typical of mass-registered scam domains.`,
      "ScamTracer heuristics", "low", "low", "lexical-hyphens",
    ));
  }

  // 8 · credential bait in path
  if (isUrl && CREDENTIAL_PATH.test(raw)) {
    const alreadyBait = out.some((f) => f.independenceGroup === "lexical-free-host" && f.severity === "critical");
    if (!alreadyBait) {
      out.push(finding(
        "content_pattern", "URL asks you to verify or sign in",
        `The address contains words like "login / verify / secure / account" — exactly where fake pages harvest passwords and OTPs.`,
        "ScamTracer heuristics", "medium", "medium", "content-credential-path",
      ));
    }
  }

  // 9 · no TLS
  if (isUrl && /^http:\/\//i.test(raw)) {
    out.push(finding(
      "lexical", "No HTTPS encryption",
      `The link uses plain http:// — traffic (including anything you type) travels unencrypted.`,
      "ScamTracer heuristics", "info", "high", "lexical-no-tls",
    ));
  }

  // 10 · double extension / executable bait in path
  if (/\.(pdf|jpg|jpeg|png|docx?|xlsx?)\.(exe|apk|scr|bat|msi|zip)$/i.test(raw)) {
    out.push(finding(
      "lexical", "Disguised executable file",
      `The link ends in a double extension — it pretends to be a document but is a program.`,
      "ScamTracer heuristics", "critical", "high", "lexical-double-ext",
    ));
  }

  // dedupe identical findings when message contains the same URL twice
  return dedupe(out);
}

// ── Message heuristics ───────────────────────────────────────────
interface MsgPattern {
  id: string;
  re: RegExp;
  title: string;
  observation: string;
  severity: Severity;
}

const MESSAGE_PATTERNS: MsgPattern[] = [
  {
    id: "otp", re: /\b(otp|one[- ]?time (code|password)|verification code|security code|send (back|me|us) (the )?code|code is[: ]?\d{4,8}|don'?t share (this )?code)\b/i,
    title: "Asks for your OTP / verification code",
    observation: "No real bank, wallet or service will ever ask you to share a one-time code. This is the #1 way accounts get stolen.",
    severity: "critical",
  },
  {
    id: "prize", re: /\b(congratulations|congrats|you(?:'ve| have)? won|winner|prize|lottery|lucky draw|claim your|reward|gift card|cash bonus|jackpot|free (gift|iphone|gift|prize))\b/i,
    title: "Prize / lottery bait",
    observation: "Unexpected winnings you never entered for are a standard scam opener.",
    severity: "high",
  },
  {
    id: "urgency", re: /\b(urgent(ly)?|immediately|right now|act now|final notice|last chance|expires? (today|in \d+|soon|tonight)|within \d+ (hours|minutes|days)|before.{0,15}(close|block|suspend))\b/i,
    title: "Manufactured urgency",
    observation: "Rushing you is a pressure tactic — it stops you from checking whether the message is real.",
    severity: "medium",
  },
  {
    id: "authority", re: /\b(whatsapp (team|official|support)|verify (your )?(account|number|identity)|account (will be |has been |is )?(suspended|blocked|banned|deactivat)|official team|system update)\b/i,
    title: "Impersonates a service or authority",
    observation: "Claiming to be an official team (WhatsApp, a bank, the government) to extract action is a hallmark of phishing.",
    severity: "high",
  },
  {
    id: "payment", re: /\b(send.{0,25}(money|payment|fee|charges?)|easypaisa|jazzcash|bank transfer|advance (fee|payment)|processing fee|delivery (fee|charges)|clearance fee|rs\.?\s?\d[\d,]*\s?(only|fee))\b/i,
    title: "Requests a payment or transfer",
    observation: "The message steers you toward sending money — often a small 'fee' to unlock a much bigger (fake) reward.",
    severity: "high",
  },
  {
    id: "threat", re: /\b(legal action|arrest|police|case (has been |will be )?(filed|registered)|pay.{0,20}or.{0,20}(face|we)|blacklist|criminal case)\b/i,
    title: "Threats and intimidation",
    observation: "Fear of legal consequences is used to force quick payment. Real institutions send proper notices, not chat threats.",
    severity: "high",
  },
  {
    id: "investment", re: /\b(double your|guaranteed (returns?|profit)|investment (opportunity|plan)|earn (daily|passive|weekly)|profit of \d+|crypto (signal|trader|investment)|forex (master|signals?)|trading (tips|account))\b/i,
    title: "Get-rich-quick / investment scheme",
    observation: "Guaranteed returns do not exist. These schemes pay early 'profits' from new victims' deposits.",
    severity: "high",
  },
  {
    id: "suspend", re: /\b(account|number|sim|card).{0,25}(suspend|blocked|locked|closed|expir|disabl)|re[- ]?verify (your|to) (account|number)|update (your )?(info|details|payment)\b/i,
    title: "Account-suspension pressure",
    observation: "Fake suspension warnings push you to a lookalike page where credentials get harvested.",
    severity: "medium",
  },
  {
    id: "delivery", re: /\b(parcel|package|shipment|customs (fee|charge|duty)|delivery (attempt|fee)|courier (fee|charge)|stuck (at|in) (customs|warehouse))\b/i,
    title: "Fake delivery / customs fee",
    observation: "A parcel you never ordered with a small 'clearance fee' is one of the most common scams in Pakistan.",
    severity: "medium",
  },
];

export function analyzeMessageText(text: string): Finding[] {
  const out: Finding[] = [];
  const lower = text.toLowerCase();

  for (const p of MESSAGE_PATTERNS) {
    if (p.re.test(lower)) {
      out.push(finding(
        "message_pattern", p.title, p.observation,
        "ScamTracer heuristics", p.severity, "high", `msg-${p.id}`,
      ));
    }
  }

  // lexical signals
  const letters = text.replace(/[^a-zA-Z]/g, "");
  if (letters.length > 40) {
    const caps = letters.replace(/[^A-Z]/g, "").length / letters.length;
    if (caps > 0.5) {
      out.push(finding(
        "lexical", "Shouting in ALL CAPS",
        `${Math.round(caps * 100)}% of the letters are capitalised — typical of panic-inducing scam broadcasts.`,
        "ScamTracer heuristics", "low", "medium", "msg-caps",
      ));
    }
  }
  if (/(!{3,}|\?{3,})/.test(text)) {
    out.push(finding(
      "lexical", "Excessive punctuation",
      "Strings of '!!!' or '???' are used to spike emotion and lower judgment.",
      "ScamTracer heuristics", "info", "medium", "msg-punct",
    ));
  }
  if (/(hi|hello|dear).{0,10}(sir|madam|customer|user)\b/i.test(lower)) {
    out.push(finding(
      "lexical", "Generic greeting",
      "You are addressed as 'sir/madam' rather than by name — mass-mailed bait.",
      "ScamTracer heuristics", "info", "low", "msg-greeting",
    ));
  }

  return dedupe(out);
}

// ── Phone / hash (honest limited checks) ──────────────────────────
export function analyzePhone(digits: string): Finding[] {
  const out: Finding[] = [];
  if (/^92/.test(digits) && digits.length === 12) {
    out.push(finding(
      "ip_intel", "Pakistani mobile number (+92)",
      "Format matches a PK mobile number. The number is cross-checked against Nox's scam-call listings — no hit means unknown, not safe.",
      "ScamTracer heuristics", "info", "high", "phone-format",
    ));
  } else {
    out.push(finding(
      "ip_intel", "Phone number format recognized",
      `Normalised to ${digits.length} digits. The number is cross-checked against Nox's scam-call listings — no hit means unknown, not safe.`,
      "ScamTracer heuristics", "info", "high", "phone-format",
    ));
  }
  return out;
}

export function analyzeHash(): Finding[] {
  return [
    finding(
      "reputation", "Valid SHA-256 hash",
      "Format checks out (64 hex characters). The fingerprint is cross-checked against the MalwareBazaar and VirusTotal hash intel — no hit means unknown, not clean.",
      "ScamTracer heuristics", "info", "high", "hash-format",
    ),
  ];
}

function dedupe(list: Finding[]): Finding[] {
  const seen = new Set<string>();
  return list.filter((f) => {
    const k = `${f.independenceGroup}:${f.title}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
