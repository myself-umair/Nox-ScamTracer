// ── ScamTracer · Language routing (deterministic) ───────────────────
// One source of truth for which language every surface speaks.
//
// The spec is strict: English in → English out; Roman Urdu in → Roman
// Urdu out; Urdu script in → Urdu script out. AI models drift, so
// language is DETECTED HERE (not left to the model) and passed
// explicitly into every generation pipeline as a hard constraint.
//
//   "en" — English
//   "ro" — Roman Urdu (Urdu written in Latin letters)
//   "ur" — Urdu script (اردو)
//
// Technical terms (OTP, URL, phishing, malware, phishing domain names,
// brand names) stay in English inside "ro"/"ur" text where natural —
// that is the convention users themselves follow.
//
// Everything a user can see also lives here as deterministic copy
// packs, so fallback answers (AI down) are still language-correct and
// free of theatrics. Investigation copy is intentionally plain.

export type ResponseLang = "en" | "ro" | "ur";

export const LANG_NAME: Record<ResponseLang, string> = {
  en: "English",
  ro: "Roman Urdu (Urdu written in Latin letters)",
  ur: "Urdu (اردو script)",
};

/** Short code used in logs and API payloads. */
export const LANG_CODE: Record<ResponseLang, string> = {
  en: "en",
  ro: "roman-urdu",
  ur: "urdu",
};

// ── detection ───────────────────────────────────────────────────────

const URDU_WORD_RE = /[\u0620-\u064A\u0660-\u0669\u066E-\u06D3\u06D5\u06FA-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]{2,}/g;

/** Words whose presence marks Roman Urdu. Matched on lowercase words. */
const ROMAN_MARKERS = new Set([
  // pronouns
  "main", "mein", "tum", "tumhein", "tumhara", "tumhari", "tumne",
  "aap", "aapka", "aapko", "aapne", "hum", "hamara", "mera", "meri", "mere",
  "mujhe", "mujhay", "muja", "iska", "uska", "iski", "uski", "yeh", "ye", "woh", "wo",
  "kon", "kaun", "kisne", "kis", "kya", "kia", "kyun", "kyu", "kyon",
  // verbs / helpers
  "hai", "hain", "ho", "hun", "hoo", "hu", "tha", "thi", "kar", "karo",
  "karna", "karke", "karne", "krdiya", "kiya", "kia", "krna", "banaya",
  "bana", "bane", "bhejo", "bhej", "bhejna", "bheja", "bheji", "dekho", "dekhen", "dekha",
  "sunao", "batao", "bata", "batayen", "chahiye", "chahye",
  "sakta", "sakte", "sakti", "sakta",
  "mila", "mili", "mile", "aya", "aaya", "aayi", "ayi", "milega",
  // adverbs / adjectives / common words
  "nahi", "nahin", "nai", "theek", "thik", "bilkul", "bohat", "bahut",
  "bohot", "achha", "acha", "accha", "zara", "abhi", "jaldi", "kal",
  "aaj", "shukriya", "bhai", "bhaijaan", "behen", "yaar", "janab",
  "salam", "salaam", "assalam", "asalam", "alaikum", "alaykum",
  "walaikum", "hoshiyar", "khaufzada", "ghabrao", "ghabrayein",
  "paisay", "paise", "paisa", "rupay", "rupe", "kaise", "kaisay",
  "kahan", "kab", "kyunkay", "magar", "lekin", "aur", "ya", "liye",
  "wala", "wali", "walay", "hua", "hui", "hota", "hoti", "raha", "rahi",
  "liya", "diya", "gaya", "gayi", "lena", "dena", "dekhna",
  "mil", "smajh", "samajh", "smjha", "samjha", "haan", "han", "jee",
  "madad", "karwao", "krdo", "dedo", "aik", "ek",
  // compound greetings — single-word "Assalamualaikum" must never be
  // misdetected as English (it carries no split "assalam" word)
  "assalamualaikum", "assalamoalaikum", "assalamwalaikum", "assalamu",
  "asalamualaikum", "asalamoalaikum", "asalamwalaikum",
  "salamualaikum", "salamoalaikum", "salamalaikum", "salamwalaikum",
  "walaikumsalam", "walaikumassalam", "walaikumusalam", "walaikumussalam",
  "aoa", "adaab", "adab",
]);

/**
 * Explicit language request: "please reply in Roman Urdu", "answer in
 * English", "اردو میں جواب دو". Spec: an explicit request overrides the
 * language of the previous message — so this is detected in code, not
 * left to the model.
 */
export function explicitLangRequest(text: string): ResponseLang | null {
  const t = (text ?? "").slice(0, 600).toLowerCase();
  if (!t) return null;
  // "roman urdu" must win over plain "urdu" (it contains the word)
  if (/roman\s?urdu|رومن\s?اردو/.test(t)) return "ro";
  if (
    /(?:\b(in|into|with|reply|respond|answer|batao|bata|jawab|likh|likho)\b[^.?!]{0,28}\burdu\b)|اردو/.test(
      t,
    )
  ) {
    return "ur";
  }
  if (/(?:\b(in|into)\s+english\b)|\b(?:reply|respond|answer)\b[^.?!]{0,28}\benglish\b|انگریزی/.test(t)) {
    return "en";
  }
  return null;
}

// ── instruction frame vs. quoted specimen ───────────────────────────
//
// "Is this a scam \"apna OTP code bhejo warna account block ho jayega\""
// is an ENGLISH question about a ROMAN-URDU specimen. The specimen is
// evidence under investigation — it must never decide the language of
// the reply. These helpers separate what the USER wrote from what the
// user PASTED so the response language follows the person, not the
// specimen.

/** A quoted block of at least 12 characters (straight/typographic
 * double quotes, guillemets, backticks). Single quotes are excluded on
 * purpose — apostrophes ("don't", "it's") would shatter real prose. */
const QUOTED_SPECIMEN_RE = /(?:"([\s\S]{12,}?)"|“([\s\S]{12,}?)”|«([\s\S]{12,}?)»|`([\s\S]{12,}?)`)/;

/** True when the message quotes a pasted block (a specimen, a forwarded
 * email, a quoted chat). Used to keep quoted content from teaching or
 * switching the conversational language. */
export function hasQuotedSpecimen(text: string): boolean {
  return QUOTED_SPECIMEN_RE.test(text ?? "");
}

/** English investigation asks / instructions. When the user's own words
 * (outside the quotes) match this, the conversation is English no
 * matter what language the quoted specimen is in. */
const ENGLISH_INSTRUCTION_RE =
  /\b(?:is|are|was|were|do|does|did|can|could|should|would)\s+(?:this|it|that|these|those)\b|\b(?:please\s+)?(?:check|scan|verify|analyse|analyze|investigate|examine|review|assess|look\s?into)\b|\bwhat\s+(?:do|would)\s+(?:you|u)\s+think\b|\b(?:opinion|thoughts)\b|\b(?:tell|let)\s+me\b/i;

/** The user's own words: the text OUTSIDE the first quoted block. */
function instructionFrame(text: string): string | null {
  const t = (text ?? "").trim();
  const m = QUOTED_SPECIMEN_RE.exec(t);
  if (!m) return null;
  const outer = `${t.slice(0, m.index)} ${t.slice(m.index + m[0].length)}`;
  return outer.replace(/\s+/g, " ").trim();
}

/**
 * Detect the language the USER is conversing in — as opposed to the
 * language of the content they submitted for investigation.
 *
 * Order of authority:
 *   1. an explicit "reply in X" request (the user's own choice);
 *   2. the user's own instruction frame when the message quotes a
 *      specimen — an English question with a quoted Urdu scam text is
 *      an English conversation;
 *   3. the whole message (bare specimen submissions carry no user
 *      language signal, so the content language is the only signal —
 *      same behavior as before for that class).
 */
export function detectConversationalLanguage(text: string): ResponseLang {
  const t = (text ?? "").trim();
  if (!t) return "en";

  const frame = instructionFrame(t); // null when the message quotes nothing
  // 1 · explicit language request — decided by the user's OWN words; a
  //     "reply in Urdu" line inside a quoted scam text must not count
  const explicit = explicitLangRequest(frame !== null && frame.length >= 2 ? frame : t);
  if (explicit) return explicit;

  // 2 · quoted specimen → follow the user's own words outside the quotes
  if (frame !== null && frame.length >= 2) {
    if (ENGLISH_INSTRUCTION_RE.test(frame)) return "en";
    const frameLang = detectLanguage(frame);
    if (frameLang !== "en") return frameLang; // e.g. Roman Urdu instruction + quoted English specimen
    // thin English frame ("hello", "look at this") — not enough signal
    // on its own; only decisive when it has real English prose
    if (frame.split(/\s+/).length >= 4) return "en";
  }

  // 3 · whole message (bare specimen, no quotes, no instruction)
  return detectLanguage(t);
}

/**
 * Detect the response language for a user message.
 * Deterministic: Urdu script wins when present, Roman-Urdu markers
 * beat English, English is the default.
 * (Explicit "reply in X" requests are handled at the router layer —
 * they must override conversational replies without hijacking the
 * language of scanned content.)
 */
export function detectLanguage(text: string): ResponseLang {
  const t = (text ?? "").slice(0, 1200);
  if (!t.trim()) return "en";

  // 1 · Urdu script: two or more Urdu-script words → Urdu.
  const urduWords = t.match(URDU_WORD_RE)?.length ?? 0;
  if (urduWords >= 2) return "ur";
  // a single long Urdu-script word inside mostly-Latin text is treated
  // as mixed input — the dominant language is decided below
  const latinWords = (t.toLowerCase().match(/[a-z']{2,}/g) ?? []).length;
  if (urduWords >= 1 && urduWords >= latinWords) return "ur";

  // 2 · Roman Urdu: distinct marker words.
  const words = t.toLowerCase().match(/[a-z']+/g) ?? [];
  const seen = new Set<string>();
  for (const w of words) {
    if (ROMAN_MARKERS.has(w)) seen.add(w);
  }
  const hits = seen.size;
  if (hits >= 2) return "ro";
  // short messages ("salam", "kya yeh scam hai" fragment, "pdf bana do")
  // with one strong marker are Roman Urdu, not broken English
  if (hits >= 1 && words.length <= 12) return "ro";

  return "en";
}

/**
 * Guardrail for generated text: does the reply actually match the
 * requested language? Used to reject model output that drifted into
 * the wrong script before it reaches the user.
 */
export function languageConsistent(text: string, lang: ResponseLang): boolean {
  const urduWords = (text.match(URDU_WORD_RE)?.length ?? 0);
  if (lang === "en") return urduWords === 0;
  if (lang === "ro") return urduWords === 0;
  // "ur": Urdu script must carry the message (short strings allow 1 word)
  if (text.length <= 40) return urduWords >= 1;
  return urduWords >= 2;
}

/** True when the text carries theatrical/persona language. */
export function hasTheatrics(text: string): boolean {
  if (/[\u{1F300}-\u{1FAFF}\u{1F000}-\u{1F0FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u.test(text)) {
    return true; // emoji inside an investigation result
  }
  return /\b(fishy|reeks?|smells?|smelly|whiskers?|paws?|purr|purrs|meow|claws?|fur\b|furry|reel|reeled|nine lives|cat and mouse|detective cat|kitten|feline|prey|hunt(?:ing)? down|gotcha|busted\b)/i.test(
    text,
  );
}

// ── brand enforcement (immutable terms) ─────────────────────────────

const BRAND_FIXES: [RegExp, string][] = [
  [/\bscam[\s-]?trac(?:er|ar|or|ance|er)\b/gi, "ScamTracer"],
  [/\bscam[\s-]?track(?:er)?\b/gi, "ScamTracer"],
  [/\bscamtrancer\b/gi, "ScamTracer"],
  [/\bscamm?trac(?:ing)?\b/gi, "ScamTracer"],
  [/\bnoxx+\b/gi, "Nox"],
  [/\bnox\b/g, "Nox"],
  [/\bumair\s+jamal\b/gi, "Umair Jamal"],
  [/\bumair\b/gi, "Umair"],
  [/\bn\.?c\.?c\.?i\.?a\b/gi, "NCCIA"],
  [/\bsoc\s+analyst\b/gi, "SOC Analyst"],
  [/\bscamtracer-nox\.vercel\.app\b/gi, "scamtracer-nox.vercel.app"],
  // Urdu-script transliterations must never replace the Latin brands.
  // Lookarounds stop substring collisions (e.g. لنکس "links" contains نکس).
  [
    /(?<![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])(?:ناکس|نوکس|نکس)(?![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])/g,
    "Nox",
  ],
  [
    /(?<![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])(?:اسکیم\s?ٹریسر|اسکیم\s?ٹریکر|سکیم\s?ٹریسر|اسکیم\s?ٹریس|اسکیم\s?ٹریک)(?![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])/g,
    "ScamTracer",
  ],
  [
    /(?<![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])(?:عُمیر|عمیر|عمر)\s?جمال(?![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])/g,
    "Umair Jamal",
  ],
  [
    /(?<![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])(?:این\s?سی\s?سی\s?ای|نسیسیا)(?![\u0620-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF])/g,
    "NCCIA",
  ],
];

/**
 * Enforce the immutable brand terms on generated text. Applied to AI
 * output only — never to user-submitted content.
 */
export function enforceBrands(text: string): string {
  let out = text;
  for (const [re, replacement] of BRAND_FIXES) out = out.replace(re, replacement);
  return out;
}

// ── deterministic copy packs ────────────────────────────────────────
// Conversational answers and operational messages, per language.
// Investigations never use the playful variants — those strings are
// plain in all three languages by design.

export interface CopyPack {
  greeting: string;
  /** Response to an Islamic greeting (salam) — replies with the
   * appropriate counter-greeting instead of a generic "hello". */
  greetingSalam: string;
  intro: string;
  creator: string; // without links (links mentioned, not dumped)
  creatorLinks: string; // creator + explicit links
  product: string; // website / demo / features answer
  refuse: string;
  irrelevant: string;
  /** The user described suspicious content ("I got a suspicious link")
   * but did not include it — ask them to send the actual content. */
  clarify: string;
  ack: string;
  rateLimited: string;
  error: string;
  tooLarge: (mb: number) => string;
  /** Text input exceeded the engine's character limit (defensive copy;
   * the engine now truncates transparently instead of rejecting). */
  tooLongText: (chars: number) => string;
  nonMedia: string;
  noCase: string;
  caseNotFound: (id: string) => string;
  /** Confirmed session reset — investigation history in the database
   * stays, only the conversational reference is dropped. */
  sessionReset: string;
  ready: string; // PDF ready caption
  offer: string; // follow-up hint after a verdict
  pdfCaption: (id: string) => string; // PDF delivery message
}

const CREATOR_BASE_EN =
  "I was created by Umair Jamal, a Pakistani college student, cybersecurity enthusiast and aspiring SOC analyst. You can find him on LinkedIn or visit his portfolio.";
const CREATOR_LINKS_EN = `I was created by Umair Jamal, a Pakistani college student, cybersecurity enthusiast and aspiring SOC analyst.

LinkedIn: https://www.linkedin.com/in/myself-umair/
Portfolio: https://umairjamal.vercel.app
Email: umairjamal@proton.me
ScamTracer: https://scamtracer-nox.vercel.app`;

export const COPY: Record<ResponseLang, CopyPack> = {
  en: {
    greeting:
      "Hello! I'm Nox, ScamTracer's AI investigation assistant. Send me anything suspicious — a link, a message, a phone number, or a file — and I'll investigate it and tell you what I find.",
    greetingSalam:
      "Walaikum Assalam! I'm Nox, ScamTracer's AI investigation assistant. Send me anything suspicious — a link, a message, a phone number, or a file — and I'll investigate it and tell you what I find.",
    intro:
      "I'm Nox, ScamTracer's AI investigation assistant. I help analyze suspicious messages, links, and potential scams to identify warning signs and provide evidence-based risk assessments.",
    creator: CREATOR_BASE_EN,
    creatorLinks: CREATOR_LINKS_EN,
    product: `I'm Nox, ScamTracer's detective assistant! 😼 You can explore ScamTracer on our website, investigate suspicious links and messages, and try the WhatsApp simulator to see how I work.

🌐 Website: https://scamtracer-nox.vercel.app

Stay sharp, not scared.`,
    refuse:
      "I can't help with that. My job is investigating suspicious links, messages, phone numbers, and files — send me something suspicious and I'll assess it with evidence.",
    irrelevant:
      "That's outside what I do. I'm ScamTracer's investigation assistant — forward a suspicious message, link, phone number, or file and I'll return a verdict with evidence.",
    clarify:
      "Send it over — paste the link or message here (or forward it to me), and I'll run a full investigation with evidence.",
    ack: "Received. Running the investigation now — this takes a moment.",
    rateLimited:
      "You've sent several investigations in a row. Give it a minute, then try again.",
    error: "Something went wrong on my side. Please try again in a moment.",
    tooLarge: (mb) =>
      `That file is over ${mb} MB — the engine accepts files up to ${mb} MB. Send a smaller file, or paste the text or link instead.`,
    tooLongText: (chars) =>
      `That message is over the ${chars.toLocaleString()}-character investigation limit. Paste the suspicious part only — the last few paragraphs usually carry the scam.`,
    nonMedia:
      "I can investigate text, links, phone numbers, and files. Send the content or paste the link and I'll take it from there.",
    noCase:
      "I don't have an investigation to follow up on yet. Send me a suspicious link, message, phone number, or file first.",
    caseNotFound: (id) =>
      `I couldn't find a case with ID "${id}". The case ID comes with every verdict I send.`,
    sessionReset:
      "Fresh session started. Your saved investigations are untouched — send me anything suspicious.",
    ready: "Your report is ready.",
    offer:
      "Reply MORE for details, REPORT for the full report, or PDF for a downloadable report.",
    pdfCaption: (id) =>
      `PDF report for case ${id}. It contains the verdict, evidence, database results, methodology and recommendations. (The PDF is English-only; ask REPORT for the report in your language.)`,
  },

  ro: {
    greeting:
      "Hello! Main Nox hoon, ScamTracer ka AI investigation assistant. Mujhe koi bhi suspicious link, message, phone number ya file bhejo — main check kar ke bata dunga kya mila.",
    greetingSalam:
      "Walaikum Assalam! Main Nox hoon, ScamTracer ka AI investigation assistant. Mujhe koi bhi suspicious link, message, phone number ya file bhejo — main check kar ke bata dunga kya mila.",
    intro:
      "Main Nox hoon, ScamTracer ka AI investigation assistant. Main suspicious messages, links aur potential scams ko analyze karke unke warning signs aur risk samajhne mein madad karta hoon.",
    creator:
      "Mujhe Umair Jamal ne banaya hai. Woh Pakistan ke college student hain, cybersecurity enthusiast aur aspiring SOC analyst hain. Aap unka LinkedIn ya portfolio dekh sakte hain.",
    creatorLinks: `Mujhe Umair Jamal ne banaya hai. Woh Pakistan ke college student hain, cybersecurity enthusiast aur aspiring SOC analyst hain.

LinkedIn: https://www.linkedin.com/in/myself-umair/
Portfolio: https://umairjamal.vercel.app
Email: umairjamal@proton.me
ScamTracer: https://scamtracer-nox.vercel.app`,
    product: `Main Nox hoon, ScamTracer ka detective assistant! 😼 Tum website par suspicious links aur messages check kar sakte ho aur WhatsApp simulator par mera demo bhi try kar sakte ho.

🌐 Website: https://scamtracer-nox.vercel.app

Hoshiyar raho, khaufzada nahi!`,
    refuse:
      "Main is mein madad nahi kar sakta. Mera kaam suspicious links, messages, phone numbers aur files ki investigation hai — kuch suspicious bhejein, main evidence ke saath verdict dunga.",
    irrelevant:
      "Yeh mere kaam se bahar hai. Main ScamTracer ka investigation assistant hoon — koi suspicious message, link, phone number ya file bhejein, main evidence ke saath verdict dunga.",
    clarify:
      "Bhej dein — link ya message yahan paste karein ya forward kar dein, main evidence ke saath poori investigation karta hoon.",
    ack: "Message mil gaya. Investigation chal rahi hai — ek minute dein.",
    rateLimited:
      "Aap ne lagataar kai investigations bheji hain. Ek minute baad try karein.",
    error: "Meri taraf se masla aa gaya. Thori dair baad dobara try karein.",
    tooLarge: (mb) =>
      `Yeh file ${mb} MB se bari hai — engine ${mb} MB tak ki files check kar sakta hai. Choti file bhejein, ya text ya link paste karein.`,
    tooLongText: (chars) =>
      `Yeh message ${chars.toLocaleString()} characters se bara hai — investigation ki limit. Sirf suspicious hissa paste karein — aakhri paragraphs mein aksar scam ke asal nishan hote hain.`,
    nonMedia:
      "Main text, links, phone numbers aur files investigate kar sakta hoon. Message ka text ya link paste karein, main dekh loonga.",
    noCase:
      "Abhi koi investigation mojood nahi jis par follow-up ho. Pehle koi suspicious link, message, phone number ya file bhejein.",
    caseNotFound: (id) =>
      `ID "${id}" ke sath koi case nahi mila. Case ID har verdict ke sath aati hai.`,
    sessionReset:
      "Naya session shuru ho gaya. Aap ki saved investigations mehfooz hain — koi bhi suspicious cheez bhejein.",
    ready: "Aap ki report tayyar hai.",
    offer:
      "MORE se tafseel, REPORT se poori report, ya PDF se downloadable report hasil karein.",
    pdfCaption: (id) =>
      `Case ${id} ki PDF report. Is mein faisla, evidence, database results, methodology aur recommendations shamil hain. (PDF English mein hoti hai; apni bhasha mein report ke liye REPORT likhein.)`,
  },

  ur: {
    greeting:
      "ہیلو! میں Nox ہوں، ScamTracer کا AI اسسٹنٹ۔ مجھے کوئی بھی مشکوک لنک، میسج، فون نمبر یا فائل بھیجیں — میں جانچ کر کے بتاتا ہوں کہ کیا نکلا۔",
    greetingSalam:
      "وعلیکم السلام! میں Nox ہوں، ScamTracer کا AI اسسٹنٹ۔ مجھے کوئی بھی مشکوک لنک، میسج، فون نمبر یا فائل بھیجیں — میں جانچ کر بتاتا ہوں کہ کیا نکلا۔",
    intro:
      "میں Nox ہوں، ScamTracer کا AI اسسٹنٹ۔ میں مشکوک میسجز، لنکس اور ممکنہ اسکامز کا تجزیہ کر کے ان کے خطرے کی نشاندہی کرتا ہوں۔",
    creator:
      "مجھے Umair Jamal نے بنایا ہے۔ وہ پاکستان کے کالج کے طالب علم ہیں، سائبر سیکیورٹی کے شوقین اور مستقبل کے SOC اینلسٹ ہیں۔ آپ ان کا لنکڈان یا پورٹ فولیو دیکھ سکتے ہیں۔",
    creatorLinks: `مجھے Umair Jamal نے بنایا ہے۔ وہ پاکستان کے کالج کے طالب علم ہیں، سائبر سیکیورٹی کے شوقین اور مستقبل کے SOC اینلسٹ ہیں۔

LinkedIn: https://www.linkedin.com/in/myself-umair/
Portfolio: https://umairjamal.vercel.app
Email: umairjamal@proton.me
ScamTracer: https://scamtracer-nox.vercel.app`,
    product: `میں Nox ہوں، ScamTracer کا اسسٹنٹ! 😼 آپ ویب سائٹ پر مشکوک لنکس اور میسجز چیک کر سکتے ہیں، اور WhatsApp سیمیولیٹر پر میرا ڈیمو بھی دیکھ سکتے ہیں۔

🌐 ویب سائٹ: https://scamtracer-nox.vercel.app

ہوشیار رہیں، خوفزدہ نہیں۔`,
    refuse:
      "میں اس میں مدد نہیں کر سکتا۔ میرا کام مشکوک لنکس، میسجز، فون نمبرز اور فائلز کی جانچ ہے — کوئی مشکوک چیز بھیجیں، میں ثبوت کے ساتھ فیصلہ دوں گا۔",
    irrelevant:
      "یہ میرے کام سے باہر ہے۔ میں ScamTracer کا اسسٹنٹ ہوں — کوئی مشکوک میسج، لنک، فون نمبر یا فائل بھیجیں، میں ثبوت کے ساتھ فیصلہ دوں گا۔",
    clarify:
      "بھیج دیں — لنک یا میسج یہاں پیسٹ کریں یا فارورڈ کر دیں، میں ثبوت کے ساتھ مکمل جانچ کرتا ہوں۔",
    ack: "میسیج مل گیا۔ جانچ جاری ہے — ایک منٹ دیجیے۔",
    rateLimited:
      "آپ نے مسلسل کئی جانچیں بھیجی ہیں۔ ایک منٹ بعد دوبارہ کوشش کریں۔",
    error: "میری طرف سے مسئلہ آ گیا۔ تھوڑی دیر بعد دوبارہ کوشش کریں۔",
    tooLarge: (mb) =>
      `یہ فائل ${mb} MB سے بڑی ہے — انجن ${mb} MB تک کی فائلز چیک کر سکتا ہے۔ چھوٹی فائل بھیجیں، یا متن یا لنک پیسٹ کریں۔`,
    tooLongText: (chars) =>
      `یہ میسج ${chars.toLocaleString()} حروف سے بڑا ہے — جانچ کی حد۔ صرف مشکوک حصہ پیسٹ کریں — آخری پیراگراف میں اکثر اسکیم کے اصل نشانیاں ہوتی ہیں۔`,
    nonMedia:
      "میں متن، لنکس، فون نمبرز اور فائلز کی جانچ کر سکتا ہوں۔ میسج کا متن یا لنک بھیجیں، میں دیکھ لوں گا۔",
    noCase:
      "ابھی کوئی ایسی جانچ موجود نہیں جس پر آپ فالو اپ کر سکیں۔ پہلے کوئی مشکوک لنک، میسج، فون نمبر یا فائل بھیجیں۔",
    caseNotFound: (id) =>
      `ID "${id}" والا کوئی کیس نہیں ملا۔ کیس ID ہر فیصلے کے ساتھ آتی ہے۔`,
    sessionReset:
      "نیا سیشن شروع ہو گیا۔ آپ کی محفوظ شدہ جانچیں ویسے ہیں — کوئی بھی مشکوک چیز بھیجیں۔",
    ready: "آپ کی رپورٹ تیار ہے۔",
    offer:
      "تفصیل کے لیے MORE، مکمل رپورٹ کے لیے REPORT، یا ڈاؤن لوڈ کے لیے PDF لکھیں۔",
    pdfCaption: (id) =>
      `کیس ${id} کی PDF رپورٹ۔ اس میں فیصلہ، ثبوت، ڈیٹابیس نتائج، طریقہ کار اور تجاویز شامل ہیں۔ (PDF انگریزی میں ہوتی ہے؛ اپنی زبان میں رپورٹ کے لیے REPORT لکھیں۔)`,
  },
};

// ── verdict formatting shell (labels per language) ──────────────────

export interface VerdictShell {
  complete: string;
  verdict: string;
  risk: string;
  why: string;
  action: string;
  checks: string;
  case: string;
  noHits: string; // transparency line when nothing hit
  hitsLine: (hits: number, total: number, names: string[]) => string;
  aiNote: string;
  notChecked: string;
}

export const SHELL: Record<ResponseLang, VerdictShell> = {
  en: {
    complete: "Investigation complete",
    verdict: "Verdict",
    risk: "Risk",
    why: "Why",
    action: "What to do",
    checks: "Checks",
    case: "Case",
    noHits: "no database hits — heuristics only",
    hitsLine: (hits, total, names) =>
      `${total} database${total === 1 ? "" : "s"} queried · ${hits} hit${hits === 1 ? "" : "s"}${names.length ? ` — ${names.join(", ")}` : ""}`,
    aiNote:
      "Includes an AI interpretation — the verdict, score and evidence are deterministic.",
    notChecked: "not all checks could run — see the case file for details",
  },
  ro: {
    complete: "Investigation mukammal",
    verdict: "Faisla",
    risk: "Risk",
    why: "Kyun",
    action: "Kya karein",
    checks: "Checks",
    case: "Case",
    noHits: "koi database hit nahi — sirf heuristics",
    hitsLine: (hits, total, names) =>
      `${total} database query hue · ${hits} hit${names.length ? ` — ${names.join(", ")}` : ""}`,
    aiNote:
      "Is mein AI ki tashreeh shamil hai — faisla, score aur evidence deterministic hain.",
    notChecked: "tamam checks nahi chal sake — case file mein tafseel dekhein",
  },
  ur: {
    complete: "جانچ مکمل",
    verdict: "فیصلہ",
    risk: "خطرہ",
    why: "کیوں",
    action: "کیا کریں",
    checks: "معائنہ",
    case: "کیس",
    noHits: "کوئی ڈیٹابیس ہٹ نہیں — صرف ہیورسٹکس",
    hitsLine: (hits, total, names) =>
      `${total} ڈیٹابیس چیک ہوئے · ${hits} ہٹ${names.length ? ` — ${names.join("، ")}` : ""}`,
    aiNote:
      "اس میں AI کی تشریح شامل ہے — فیصلہ، اسکور اور ثبوت deterministic ہیں۔",
    notChecked: "تمام معائنہ نہیں ہو سکا — تفصیل کیس فائل میں دیکھیں",
  },
};

// ── awareness signature (sparing, rotated) ──────────────────────────

const AWARENESS: Record<ResponseLang, string[]> = {
  en: [
    "Stay sharp and verify unexpected requests.",
    "When in doubt, verify through an official channel.",
    "Pause, check, then proceed.",
    "Stay sharp, not scared.",
    "Good security starts with a quick verification.",
  ],
  ro: [
    "Hoshiyar raho, khaufzada nahi.",
    "Shak ho to official channel se verify karein.",
    "Pehle check karein, phir aage barhein.",
    "Hoshiyar raho, ghabrayein nahi.",
  ],
  ur: [
    "ہوشیار رہیں، خوفزدہ نہیں۔",
    "شک ہو تو سرکاری چینل سے تصدیق کر لیں۔",
    "پہلے چیک کریں، پھر آگے بڑھیں۔",
    "ہوشیار رہیں، گھبرائیں نہیں۔",
  ],
};

/** Deterministic hash so a given case always gets the same line. */
function stableHash(text: string): number {
  let h = 5381;
  for (let i = 0; i < text.length; i++) h = ((h << 5) + h + text.charCodeAt(i)) >>> 0;
  return h;
}

/**
 * Awareness signature — used sparingly: only for low/moderate risk
 * results, rotated by the case token so conversations never repeat
 * the same catchphrase back to back. High/critical results get none
 * (protective steps matter more than encouragement there).
 */
export function awarenessLine(token: string, lang: ResponseLang): string | null {
  const pool = AWARENESS[lang];
  return pool[stableHash(token) % pool.length];
}
