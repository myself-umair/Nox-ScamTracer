// ── ScamTracer · Risk-tier communication & recommendation policy ────
// The recommendation is NOT generated. It is selected from this module
// by the deterministic risk tier (spec: "calm when the evidence is
// calm, serious when the evidence is serious") and the actual finding
// families, then handed to every surface (web, WhatsApp, PDF) so all
// three stay consistent.
//
// Hard rules encoded here:
//   · low      → reassuring, no delete/block/report language
//   · moderate → explain indicators, recommend verification; no
//                delete/block/report by default
//   · high     → firm and protective; hold risky actions pending
//                verification; no exaggeration beyond evidence
//   · critical → direct and urgent, justified; block/report guidance
//                only when the evidence warrants it
//   · confirmed malicious (verified threat-intel match) → decisive
//     language + reporting destinations (platform, NCCIA in Pakistan,
//     bank when financial exposure) + preserve-evidence advice
//   · urgency alone never becomes "delete it" — it is explained as a
//     manipulation tactic that legitimate messages also use

import type { Finding, ScanResult } from "./types";
import { awarenessLine, COPY, enforceBrands, type ResponseLang } from "./language";

export type RiskTier = "low" | "moderate" | "high" | "critical";

/** Spec bands: 0–24 low, 25–49 moderate, 50–74 high, 75–100 critical. */
export function riskTierOf(score: number): RiskTier {
  if (score >= 75) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "moderate";
  return "low";
}

// ── finding families (matched against independenceGroup ids) ────────

const URGENCY_FAMILIES = new Set([
  "msg-urgency", "msg-caps", "msg-punct", "msg-greeting",
]);
const HARD_SCIAM_FAMILIES = new Set([
  "msg-otp", "msg-prize", "msg-authority", "msg-payment", "msg-threat",
  "msg-investment", "msg-suspend", "msg-delivery",
  "brand-impersonation", "lexical-free-host", "lexical-double-ext",
  "lexical-punycode", "lexical-ip-host", "content-credential-path",
]);

function families(findings: Finding[]): Set<string> {
  return new Set(findings.map((f) => f.independenceGroup));
}

/**
 * True when the ONLY signals are urgency/styling (manufactured urgency,
 * shouting, punctuation). Spec section 6: urgency can be social
 * engineering, but it is also common in legitimate communications —
 * it alone must not trigger delete/report advice.
 */
export function isUrgencyOnly(findings: Finding[]): boolean {
  const material = findings.filter((f) => f.severity !== "info");
  if (material.length === 0) return false;
  return material.every((f) => URGENCY_FAMILIES.has(f.independenceGroup));
}

export function hasFinancialAngle(c: Pick<ScanResult, "categories" | "findings">): boolean {
  return (
    (c.categories ?? []).some((cat) => cat.subject === "Financial Risk" && cat.score >= 25) ||
    c.findings.some(
      (f) =>
        f.independenceGroup === "msg-payment" ||
        f.independenceGroup === "msg-otp" ||
        /payment|bank detail|transfer|gift card|otp/i.test(`${f.title} ${f.observation}`),
    )
  );
}

/**
 * Confirmed-malicious per spec 15.A: a reliable threat-intelligence
 * match (malware verdict) or a likely-scam verdict corroborated by a
 * real database hit. Heuristic suspicion alone never qualifies.
 */
export function confirmedMalicious(c: ScanResult): boolean {
  if (c.verdict === "malicious") return true;
  if (c.verdict === "likely_scam" && c.databases.some((d) => d.status === "hit")) {
    return true;
  }
  return false;
}

function hitSources(c: ScanResult): string[] {
  return c.databases
    .filter((d) => d.status === "hit")
    .map((d) => d.name);
}

// ── tier copy ───────────────────────────────────────────────────────

export interface TierCopy {
  summary: string;
  action: string;
}

const TIER_COPY: Record<RiskTier, Record<ResponseLang, TierCopy>> = {
  low: {
    en: {
      summary:
        "No major scam indicators were detected in the available information. This appears relatively low risk, but stay aware and verify unexpected requests before sharing sensitive information.",
      action:
        "Nothing here requires action. Stay aware, and verify unexpected requests through an official channel before sharing sensitive information.",
    },
    ro: {
      summary:
        "Available information mein koi bara scam nishan nahi mila. Yeh mamooli tor par kam khatra lagta hai — hoshiyar rahein aur sensitive information share karne se pehle ajnabi requests ko verify karein.",
      action:
        "Abhi koi action ki zaroorat nahi. Hoshiyar rahein — sensitive information share karne se pehle request ko official channel se verify karein.",
    },
    ur: {
      summary:
        "دستیاب معلومات میں کوئی بڑا اسکام نہیں ملا۔ یہ نسبتاً کم خطرہ لگتا ہے — ہوشیار رہیں اور حساس معلومات شیئر کرنے سے پہلے غیر متوقع درخواستوں کی تصدیق کر لیں۔",
      action:
        "ابھی کوئی کارروائی ضروری نہیں۔ ہوشیار رہیں — حساس معلومات شیئر کرنے سے پہلے درخواست کو سرکاری چینل سے تصدیق کر لیں۔",
    },
  },
  moderate: {
    en: {
      summary:
        "Some details deserve a closer look, but the available evidence isn't enough to confirm a scam. Suspicious behavior is not proof of fraud.",
      action:
        "Verify the sender and the request through an official channel before clicking links or sharing sensitive information. There isn't enough evidence to confirm malicious intent.",
    },
    ro: {
      summary:
        "Kuch cheezein dekhne ke laiq hain, lekin available evidence scam confirm karne ke liye kaafi nahi. Suspicious hone ka matlab scam hone ka sabit nahi.",
      action:
        "Links ya sensitive information share karne se pehle sender aur request ko official channel se verify karein. Malicious hone ka abhi poora saboot nahi hai.",
    },
    ur: {
      summary:
        "کچھ تفصیلات پر غور کیا جا سکتا ہے، لیکن دستیاب ثبوت اسکام کی تصدیق کے لیے کافی نہیں۔ مشکوک ہونا اسکام ہونے کا ثابت نہیں۔",
      action:
        "لنکس کھولنے یا حساس معلومات شیئر کرنے سے پہلے بھیجنے والے اور درخواست کو سرکاری چینل سے تصدیق کر لیں۔ نقصان دہ ہونے کا ابھی پورا ثبوت نہیں۔",
    },
  },
  high: {
    en: {
      summary:
        "Multiple warning signs line up with known scam tactics. Treat this as risky until you can verify it through an official source.",
      action:
        "Avoid clicking links, replying, or sending money, OTPs or credentials while this is unverified. If you genuinely need this service, contact it directly through its official app or helpline.",
    },
    ro: {
      summary:
        "Kai warning signs jani-maane scam tactics se milte hain. Jab tak official source se verify na ho, isay risky samjhein.",
      action:
        "Jab tak verify na ho, links click karna, reply karna, ya paise, OTP ya password bhejne se gurez karein. Zaroorat ho to official app ya helpline se raabta karein.",
    },
    ur: {
      summary:
        "متتبہ نشانیاں معروف اسکام حکمتِ عملی سے ملتی ہیں۔ جب تک سرکاری ذریعے سے تصدیق نہ ہو، اسے خطرناک سمجھیں۔",
      action:
        "جب تک تصدیق نہ ہو، لنکس کھولنے، جواب دینے، یا رقم، او ٹی پی یا پاس ورڈ بھیجنے سے گریز کریں۔ ضرورت ہو تو سرکاری ایپ یا ہیلپ لائن سے رابطہ کریں۔",
    },
  },
  critical: {
    en: {
      summary:
        "Strong, corroborated evidence indicates this is a scam or malicious content. Interacting with it puts your money, accounts, or device at risk.",
      action:
        "Do not click links, reply, pay, or share any codes or credentials. Block the sender if contact continues, and preserve the message and any links as evidence for reporting.",
    },
    ro: {
      summary:
        "Mazboot aur milte-julte saboot batate hain ke yeh scam ya malicious content hai. Isay open ya forward karna aap ke paison, accounts ya device ke liye khatarnak hai.",
      action:
        "Links click na karein, reply na karein, paise ya codes/password share na karein. Sender ko block karein aur message ko report ke liye save rakhein.",
    },
    ur: {
      summary:
        "مضبوط اور ہم آہنگ ثبوت بتاتے ہیں کہ یہ اسکام یا نقصان دہ مواد ہے۔ اس سے interaction آپ کے پیسوں، اکاؤنٹس یا ڈیوائس کے لیے خطرناک ہے۔",
      action:
        "لنکس نہ کھولیں، جواب نہ دیں، رقم یا کوڈز/پاس ورڈ شیئر نہ کریں۔ بھیجنے والے کو بلاک کریں اور رپورٹ کے لیے میسج محفوظ رکھیں۔",
    },
  },
};

// special case: only urgency-family signals fired (spec §6)
const URGENCY_ONLY: Record<ResponseLang, TierCopy> = {
  en: {
    summary:
      "The message uses urgency to encourage a quick response. This can be a manipulation tactic, but urgency alone doesn't confirm a scam — legitimate messages can be urgent too.",
    action:
      "Verify the sender and the request through an official channel before clicking links or sharing sensitive information. There isn't enough evidence to confirm malicious intent.",
  },
  ro: {
    summary:
      "Message jaldi se jawab dene par majboor karta hai. Yeh manipulation tactic ho sakta hai, lekin sirf jaldi ka hona scam ka sabit nahi — asli messages bhi jaldi ho sakte hain.",
    action:
      "Links ya sensitive information share karne se pehle sender aur request ko official channel se verify karein. Malicious hone ka abhi poora saboot nahi hai.",
  },
  ur: {
    summary:
      "میسیج جلد جواب دینے پر اکساتا ہے۔ یہ دھوکے کی حکمتِ عملی ہو سکتی ہے، لیکن صرف جلدی اسکام کا ثابت نہیں — اصلی میسجز بھی جلدی ہو سکتے ہیں۔",
    action:
      "لنکس کھولنے یا حساس معلومات شیئر کرنے سے پہلے بھیجنے والے اور درخواست کو سرکاری چینل سے تصدیق کر لیں۔ نقصان دہ ہونے کا ابھی پورا ثبوت نہیں۔",
  },
};

// inconclusive / not enough evidence
const UNCERTAIN: Record<ResponseLang, TierCopy> = {
  en: {
    summary:
      "There isn't enough reliable evidence to call this either way. Uncertainty is not safety — treat it with healthy suspicion until verified.",
    action:
      "If this claims to be from a bank, courier, or service, contact them through their official channel. Avoid sharing sensitive information until the request is verified.",
  },
  ro: {
    summary:
      "Reliable evidence itna nahi ke faisla ho sake. Uncertain hona safe hone ka matlab nahi — verify hone tak ehtiyat rakhein.",
    action:
      "Agar yeh bank, courier ya service ke naam se hai to unse official channel se raabta karein. Verify hone tak sensitive information share na karein.",
  },
  ur: {
    summary:
      "قابلِ اعتماد ثبوت اتنا نہیں کہ فیصلہ ہو سکے۔ غیر یقینی ہونا محفوظ ہونے کا مطلب نہیں — تصدیق تک احتیاط رکھیں۔",
    action:
      "اگر یہ بینک، کورئیر یا سروس کے نام سے ہے تو ان سے سرکاری چینل سے رابطہ کریں۔ تصدیق تک حساس معلومات شیئر نہ کریں۔",
  },
};

export function tierCopyFor(
  c: Pick<ScanResult, "verdict" | "riskScore" | "findings">,
  lang: ResponseLang,
): TierCopy {
  if (c.verdict === "inconclusive") return UNCERTAIN[lang];
  if (isUrgencyOnly(c.findings)) return URGENCY_ONLY[lang];
  return TIER_COPY[riskTierOf(c.riskScore)][lang];
}

// ── confirmed-malicious reporting guidance (spec §15) ───────────────

/**
 * Decisive, evidence-attributed guidance appended to confirmed-malicious
 * results. Sources are named only when a real database hit exists —
 * nothing is fabricated. Reporting destinations depend on the incident:
 * platform of origin always; NCCIA for Pakistan cybercrime; bank only
 * when money or financial data was involved.
 */
export function reportingGuidance(c: ScanResult, lang: ResponseLang): string | null {
  if (!confirmedMalicious(c)) return null;
  const sources = hitSources(c);
  const financial = hasFinancialAngle(c);
  const isFile = c.inputType === "file" || c.inputType === "hash";
  const src =
    sources.length > 0
      ? sources.join(", ")
      : "multiple corroborating technical indicators";

  if (lang === "ro") {
    return [
      `Tasdeeq shuda khatarnak content — detection source: ${src}.`,
      isFile
        ? "Is file ko open ya run na karein. Agar chala diya ho to device ko network se alag karein aur sensitive logins na karein."
        : "Is link ya message se interact na karein — click, reply ya payment kuch nahi.",
      "Maujooda passwords official website se change karein agar koi password/OTP share hua ho.",
      financial
        ? "Agar paise bhej chuke hain ya banking details share hue hain to foran apne bank se official channel ke zariye raabta karein."
        : "",
      "Meesage, link, screenshots aur timestamps ko evidence ke tor par save rakhein — report se pehle delete na karein.",
      "Report karein: jis platform par aaya (WhatsApp, email waghera) wahan report karein; Pakistan mein cyber fraud ki soorat mein NCCIA (National Cyber Crime Investigation Agency) ko official complaint portal ke zariye shikayat karein.",
    ]
      .filter(Boolean)
      .join("\n");
  }
  if (lang === "ur") {
    return [
      `تصدیق شدہ خطرناک مواد — detection ذریعہ: ${src}۔`,
      isFile
        ? "اس فائل کو کھولیں یا چلائیں نہیں۔ اگر چلا چکے ہیں تو ڈیوائس کو نیٹ ورک سے الگ کریں اور حساس لاگ اِن نہ کریں۔"
        : "اس لنک یا میسج سے کوئی interaction نہ کریں — نہ کلک کریں، نہ جواب دیں، نہ ادائیگی کریں۔",
      "اگر کوئی پاس ورڈ یا او ٹی پی شیئر ہوا ہو تو موجودہ پاس ورڈ سرکاری ویب سائٹ سے فوراً تبدیل کریں۔",
      financial
        ? "اگر پیسے بھیج چکے ہیں یا بینکنگ کی معلومات شیئر ہوئی ہیں تو فوراً اپنے بینک سے سرکاری چینل کے ذریعے رابطہ کریں۔"
        : "",
      "میسیج، لنک، اسکرین شاٹس اور ٹائم اسٹیمپس رپورٹ کے لیے محفوظ رکھیں — رپورٹ سے پہلے delete نہ کریں۔",
      "رپورٹ کریں: جس پلیٹ فارم سے میسج آیا وہاں رپورٹ کریں؛ پاکستان میں سائبر فراڈ کی صورت میں NCCIA (National Cyber Crime Investigation Agency) کے سرکاری complaint portal کے ذریعے شکایت درج کریں۔",
    ]
      .filter(Boolean)
      .join("\n");
  }
  return [
    `Confirmed malicious content — detection source: ${src}.`,
    isFile
      ? "Do not open or run this file. If you already executed it, disconnect the device from the network if compromise is suspected, and avoid sensitive logins on it."
      : "Do not interact with this link or message — no clicks, no replies, no payments.",
    "If any password or OTP was shared, change the affected password from the official website now.",
    financial
      ? "If money was sent or financial details were exposed, contact your bank immediately through its official contact channels."
      : "",
    "Preserve the message, link, screenshots, and timestamps as evidence — do not delete them before reporting.",
    "Report it: on the platform where you received it (WhatsApp, email, etc.), and if this involves attempted cyber fraud in Pakistan, file a complaint with NCCIA (National Cyber Crime Investigation Agency) through its official complaint channels.",
  ]
    .filter(Boolean)
    .join("\n");
}

// ── "why" bullets from real findings ────────────────────────────────

/** Short evidence bullets: "Title — observation" from verified findings. */
export function evidenceBullets(findings: Finding[], max = 3): string[] {
  const material = findings
    .filter((f) => f.severity !== "info")
    .sort((a, b) => rank(b.severity) - rank(a.severity));
  const lines = material
    .slice(0, max)
    .map((f) => `${f.title} — ${f.observation}`);
  if (lines.length === 0 && findings.length > 0) {
    // only info-level findings exist; show one honestly labeled line
    const f = findings[0];
    return [`${f.title} — ${f.observation}`];
  }
  return lines;
}

function rank(s: Finding["severity"]): number {
  return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[s];
}

// ── assembled deterministic voice (AI-off fallback + AI anchor) ──────

export interface VoicePlan {
  summary: string;
  action: string;
  why: string[];
  awareness: string | null;
  guidance: string | null; // confirmed-malicious reporting block
}

/**
 * Fully deterministic voice plan for a case: tier-appropriate summary,
 * policy-compliant action, evidence bullets, sparse awareness line and
 * (when confirmed) the reporting guidance block. The AI narration layer
 * may enrich summary/why but may NOT replace the action or the guidance.
 */
export function buildVoicePlan(c: ScanResult, lang: ResponseLang): VoicePlan {
  const copy = tierCopyFor(c, lang);
  const tier = riskTierOf(c.riskScore);
  const guidance = reportingGuidance(c, lang);
  const awareness =
    (tier === "low" || tier === "moderate") && !guidance
      ? awarenessLine(c.token, lang)
      : null;
  return {
    summary: copy.summary,
    action: copy.action,
    why: evidenceBullets(c.findings),
    awareness,
    guidance,
  };
}

/** Final-output polish: brand enforcement + whitespace. */
export function polish(text: string): string {
  return enforceBrands(text.replace(/\s+/g, " ").trim());
}

// re-export convenience strings used by API layers
export { COPY };
