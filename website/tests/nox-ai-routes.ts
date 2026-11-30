// ── ScamTracer · AI-on routing tests (stubbed provider endpoint) ─────
// Spins up a local chat-completions stub and points the REAL provider
// transport at it. Runs twice — once per transport:
//
//   AI_TEST_TRANSPORT=glm    (default) OpenAI-compatible /chat/completions
//   AI_TEST_TRANSPORT=gemini Google generateContent shape
//
// This exercises the actual request/response path — not a module mock:
//
//   · AI request succeeds → the LLM reply IS the answer (ai=true)
//   · follow-up / scan intents carry no model text (verdicts stay
//     with the deterministic engine — never fabricated by the model)
//   · language drift, missing creator facts, invented product links
//     → repaired with the deterministic copy packs
//   · malformed model output, HTTP 500, timeouts and an unreachable
//     engine → deterministic multilingual fallback, no crash
//
//   bun tests/nox-ai-routes.ts                        (GLM transport)
//   AI_TEST_TRANSPORT=gemini bun tests/nox-ai-routes.ts
//
// (Fully-live AI behavior against the real provider is verified
// separately by tests/live-verify.ts against a running server.)

import http from "node:http";

const TRANSPORT = process.env.AI_TEST_TRANSPORT === "gemini" ? "gemini" : "glm";

if (TRANSPORT === "gemini") {
  process.env.AI_PROVIDER = "gemini";
  process.env.GEMINI_API_KEY = "test-key";
  process.env.GEMINI_API_BASE = "http://127.0.0.1:3939";
  // exercise the per-provider default-model resolution too
  delete process.env.AI_MODEL;
} else {
  process.env.AI_PROVIDER = "glm";
  process.env.GLM_API_KEY = "test-key";
  process.env.GLM_API_BASE = "http://127.0.0.1:3939";
}

let pass = 0;
let fail = 0;
const failures: string[] = [];

function check(name: string, ok: boolean, detail?: string): void {
  if (ok) {
    pass++;
    console.log(`  PASS  ${name}`);
  } else {
    fail++;
    failures.push(name);
    console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

// ── the stub: mode + deterministic per-message model behavior ──────

type Mode = "ok" | "malformed" | "error500" | "hang";
let mode: Mode = "ok";

function modelReplyFor(user: string): string {
  const j = (intent: string, reply: string) => JSON.stringify({ intent, reply });
  if (user.includes("السلام علیکم")) {
    return j("greeting", "وعلیکم السلام! میں Nox ہوں، ScamTracer کا AI اسسٹنٹ۔ آپ کو کس چیز میں مدد چاہیے؟");
  }
  if (user.includes("سلام علیکم")) {
    // deliberately WRONG language: English reply to an Urdu greeting —
    // the router must repair it with the Urdu copy pack
    return j("greeting", "Hello! I am Nox, the assistant of ScamTracer. How can I help you today?");
  }
  if (user.includes("Assalamualaikum")) {
    return j("greeting", "Walaikum Assalam! Main Nox hoon, ScamTracer ka AI investigation assistant. Bataiye, kya check karwana hai?");
  }
  if (user.includes("Hello, what can you do?")) {
    return j("intro", "I'm Nox, ScamTracer's AI investigation assistant. I analyze suspicious messages, links and files, and explain the risk with evidence.");
  }
  if (user.includes("tell me more")) {
    return j("followup_details", "MORE");
  }
  if (user.includes("bumper draw")) {
    return j("scan", "SCAN");
  }
  if (user.includes("خالہ")) {
    return j("clarify", "مجھے وہ میسج بھیج دیں، میں اس کا مکمل تجزیہ کر کے بتاتا ہوں۔");
  }
  if (user.includes("ajeeb sa message")) {
    return j("clarify", "Bhai woh message mujhe bhej dein, main check kar ke bata dunga.");
  }
  if (user.includes("My friend got a strange text")) {
    return j("clarify", "Ask her to forward it here — I'll analyze the text and explain what the evidence shows.");
  }
  if (user.includes("weather like on Mars")) {
    return j("irrelevant", "That's outside what I do. I investigate suspicious links, messages, phone numbers and files — send me something suspicious and I'll give you an evidence-backed verdict.");
  }
  if (user.includes("who is your maker")) {
    // deliberately missing the creator's name — fact guard must fire
    return j("creator", "I was built by a talented student.");
  }
  if (user.includes("show me your site")) {
    // deliberately inventing a link — product fact guard must fire
    return j("product", "Sure, visit example.org to try it!");
  }
  return j("greeting", "Hello! I'm Nox. Send me anything suspicious and I'll investigate it.");
}

/** Extract the last user-role content from either wire format. */
function userContentFrom(body: string): string {
  try {
    const parsed = JSON.parse(body) as {
      messages?: { role?: string; content?: string }[];
      contents?: { role?: string; parts?: { text?: string }[] }[];
    };
    if (parsed.contents) {
      // Gemini shape — roles are user / model
      const turns = [...parsed.contents].reverse();
      for (const t of turns) {
        if (t.role === "user") return (t.parts ?? []).map((p) => p.text ?? "").join("");
      }
      return "";
    }
    return parsed.messages?.find((m) => m.role === "user")?.content ?? "";
  } catch {
    return "";
  }
}

const server = http.createServer((req, res) => {
  if (mode === "error500") {
    res.writeHead(500, { "content-type": "text/plain" });
    res.end("upstream exploded");
    return;
  }
  if (mode === "hang") return; // never respond → timeout path
  let body = "";
  req.on("data", (c: Buffer) => (body += c.toString()));
  req.on("end", () => {
    const user = userContentFrom(body);
    const content =
      mode === "malformed"
        ? "Sorry — I would rather answer this in plain prose, not JSON."
        : modelReplyFor(user);
    res.writeHead(200, { "content-type": "application/json" });
    if (TRANSPORT === "gemini") {
      res.end(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: content }] } }],
        }),
      );
    } else {
      res.end(
        JSON.stringify({ choices: [{ message: { role: "assistant", content } }] }),
      );
    }
  });
});

// ── the runner ──────────────────────────────────────────────────────

async function main() {
  await new Promise<void>((resolve) => server.listen(3939, "127.0.0.1", resolve));
  console.log(`── 21 · AI available (${TRANSPORT} transport): LLM is the primary conversational layer ──`);

  const { routeSurfaceMessage } = await import("../src/lib/engine/surface-router");
  const { languageConsistent } = await import("../src/lib/engine/language");

  // 1 · Urdu-script greeting — the reported failure, now model-answered
  const a1 = await routeSurfaceMessage("السلام علیکم");
  check(
    "AI-on ur: السلام علیکم → model greeting reply in Urdu",
    a1.intent === "greeting" && a1.ai === true && a1.lang === "ur" &&
      (a1.reply ?? "").startsWith("وعلیکم السلام"),
    `intent=${a1.intent} ai=${a1.ai} lang=${a1.lang}`,
  );
  check("AI-on ur: reply passes language consistency", languageConsistent(a1.reply ?? "", "ur"));

  // 2 · language drift — English reply to Urdu input is repaired
  const a2 = await routeSurfaceMessage("سلام علیکم");
  check(
    "AI-on ur: drifted language → deterministic Urdu copy",
    a2.intent === "greeting" && a2.ai === false && a2.reply?.startsWith("وعلیکم السلام"),
    `intent=${a2.intent} ai=${a2.ai}`,
  );

  // 3 · Roman Urdu greeting through the model
  const a3 = await routeSurfaceMessage("Assalamualaikum");
  check(
    "AI-on ro: Assalamualaikum → model reply in Roman Urdu",
    a3.intent === "greeting" && a3.ai === true && a3.lang === "ro" &&
      (a3.reply ?? "").startsWith("Walaikum Assalam"),
    `intent=${a3.intent} ai=${a3.ai} lang=${a3.lang}`,
  );

  // 4 · English capability question through the model
  const a4 = await routeSurfaceMessage("Hello, what can you do?");
  check(
    "AI-on en: capability question → model intro reply",
    a4.intent === "intro" && a4.ai === true && (a4.reply ?? "").includes("Nox"),
    `intent=${a4.intent} ai=${a4.ai}`,
  );

  // 5 · follow-up — the model classifies, the ANSWER comes from case
  //     data (no model text, no fabricated verdict)
  const a5 = await routeSurfaceMessage("tell me more", { hasCase: true });
  check(
    "AI-on: follow-up classified by model, reply stays empty (case data answers)",
    a5.intent === "followup_details" && a5.ai === true && !a5.reply,
    `intent=${a5.intent} ai=${a5.ai}`,
  );

  // 6 · model says SCAN → engine runs; the model never writes a verdict
  const a6 = await routeSurfaceMessage(
    "My cousin says he won an international bumper draw and now they are asking for paperwork fees via a courier",
  );
  check(
    "AI-on: model SCAN classification carries no verdict text",
    a6.intent === "scan" && a6.ai === true && !a6.reply,
    `intent=${a6.intent} ai=${a6.ai}`,
  );

  // 7 · Urdu-script request the model clarifies (content not included)
  const a7 = await routeSurfaceMessage("میری خالہ کو ایک عجیب میسج آیا تھا، میں جاننا چاہتا ہوں کیا کرنا چاہیے");
  check(
    "AI-on ur: described-but-not-included → model asks for it in Urdu",
    a7.intent === "clarify" && a7.ai === true && a7.lang === "ur" &&
      languageConsistent(a7.reply ?? "", "ur"),
    `intent=${a7.intent} ai=${a7.ai} lang=${a7.lang}`,
  );

  // 8 · Roman Urdu request — the describe-without-content guard is a
  //     tier-1 rule, so it answers deterministically (guides to send
  //     the content) without spending a model call
  const a8 = await routeSurfaceMessage("bhai mujhe kal ek ajeeb sa message aaya tha, kya karoon?");
  check(
    "AI-on ro: casual scam question → clarify in Roman Urdu (deterministic guard)",
    a8.intent === "clarify" && a8.lang === "ro" && (a8.reply ?? "").includes("Bhej dein"),
    `intent=${a8.intent} ai=${a8.ai} lang=${a8.lang}`,
  );

  // 8b · a phrasing the guard does NOT catch → the model clarifies
  const a8b = await routeSurfaceMessage("My friend got a strange text, what should she do?");
  check(
    "AI-on en: indirect described content → model asks for it",
    a8b.intent === "clarify" && a8b.ai === true && (a8b.reply ?? "").includes("forward it here"),
    `intent=${a8b.intent} ai=${a8b.ai}`,
  );

  // 9 · off-mission chatter answered by the model
  const a9 = await routeSurfaceMessage("What's the weather like on Mars?");
  check(
    "AI-on en: off-mission question → model irrelevant reply",
    a9.intent === "irrelevant" && a9.ai === true && (a9.reply ?? "").length > 20,
    `intent=${a9.intent} ai=${a9.ai}`,
  );

  // 10 · creator facts are guarded even when the model drifts
  const a10 = await routeSurfaceMessage("who is your maker");
  check(
    "AI-on: creator reply without the facts → deterministic copy",
    a10.intent === "creator" && a10.ai === false && (a10.reply ?? "").includes("Umair Jamal"),
    `intent=${a10.intent} ai=${a10.ai}`,
  );

  // 11 · product links are guarded even when the model invents one
  const a11 = await routeSurfaceMessage("show me your site");
  check(
    "AI-on: invented product link → deterministic copy with official URL",
    a11.intent === "product" && a11.ai === false &&
      (a11.reply ?? "").includes("https://scamtracer-nox.vercel.app"),
    `intent=${a11.intent} ai=${a11.ai}`,
  );

  console.log("── 22 · AI failures → deterministic fallback, no crash ──");

  // 12 · malformed model output (no JSON) → fallback
  mode = "malformed";
  const b1 = await routeSurfaceMessage("hello");
  check(
    "AI malformed output → deterministic greeting",
    b1.intent === "greeting" && b1.ai === false && b1.reply === (await import("../src/lib/engine/language")).COPY.en.greeting,
    `intent=${b1.intent} ai=${b1.ai}`,
  );

  // 13 · HTTP 500 upstream → fallback (one retry, then deterministic)
  mode = "error500";
  const b2 = await routeSurfaceMessage("good evening");
  check(
    "AI HTTP 500 → deterministic greeting, conversation survives",
    b2.intent === "greeting" && b2.ai === false,
    `intent=${b2.intent} ai=${b2.ai}`,
  );

  // 14 · timeout (server hangs; router bounds at 14s + one retry) →
  //      fallback, no crash — this case takes ~30s by design
  mode = "hang";
  const t0 = Date.now();
  const b3 = await routeSurfaceMessage("kaise ho");
  check(
    "AI timeout → deterministic Roman Urdu greeting, no crash",
    b3.intent === "greeting" && b3.ai === false && b3.lang === "ro" &&
      (b3.reply ?? "").startsWith("Hello! Main Nox"),
    `intent=${b3.intent} ai=${b3.ai} lang=${b3.lang} (${Math.round((Date.now() - t0) / 1000)}s)`,
  );

  // 15 · engine completely unreachable → fallback
  await new Promise<void>((resolve) => server.close(() => resolve()));
  const b4 = await routeSurfaceMessage("who are you");
  check(
    "AI unreachable → deterministic intro",
    b4.intent === "intro" && b4.ai === false && (b4.reply ?? "").includes("Nox"),
    `intent=${b4.intent} ai=${b4.ai}`,
  );

  // 16 · no fabricated security verdicts anywhere in the AI-offline
  //       path: conversational routes never carry verdict-shaped
  //       output (risk scores, verdict labels, database claims)
  const verdictShaped =
    /\b\d{1,3}\s*\/\s*100\b|^\s*(?:verdict|faisla|فیصلہ)\s*[::]/im;
  const noVerdict = [b1.reply, b2.reply, b3.reply, b4.reply].every(
    (r) => !verdictShaped.test(r ?? ""),
  );
  check("fallback replies never fabricate verdicts", noVerdict);

  console.log(`\n═══ RESULT (${TRANSPORT}): ${pass} passed, ${fail} failed ═══`);
  if (failures.length) {
    console.log("Failed scenarios:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}

main().catch((e) => {
  console.error("runner crashed:", e);
  process.exit(1);
});
