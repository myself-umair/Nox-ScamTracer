// Live verification of the post-guardrail upgrades (small, targeted —
// reuses the AI gate cache where possible to keep credit usage low).
const BASE = "http://localhost:3000";

async function wa(message, sender, label) {
  const t0 = Date.now();
  const res = await fetch(`${BASE}/api/whatsapp`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ message, sender }),
  });
  const data = await res.json();
  console.log(`\n=== ${label} (${Date.now() - t0}ms)`);
  console.log(`lang=${data.lang} intent=${data.intent ?? "-"} case=${data.case?.token ?? "-"}`);
  console.log((data.reply ?? JSON.stringify(data)).slice(0, 600).replace(/\n{3,}/g, "\n\n"));
  return data;
}

const LONG_BANK =
  "Is this a scam? Dear Customer, we noticed an unusual transaction attempt on your account earlier today. " +
  "For your security, the transaction has been temporarily held pending verification of your banking credentials. " +
  "Please confirm your account details through the secure portal linked below within 24 hours, or your access " +
  "will remain restricted and the pending transfer will be cancelled. Thank you for your cooperation.";

// 1 · the reported bug: long message must NOT return the welcome text
const r1 = await wa(LONG_BANK, "live-test-a", "1 · LONG bank notification (reported bug)");
const ok1 = r1.intent === "scan" && r1.case && !r1.reply.includes("Send me anything suspicious");

// 2 · identical repeat → fresh case (not a stale cached case)
const r2 = await wa(LONG_BANK, "live-test-a", "2 · identical repeat (fresh investigation)");
const ok2 = r2.case && r1.case && r2.case.token !== r1.case.token && r2.case.verdict === r1.case.verdict;

// 3 · reset command
const r3 = await wa("reset", "live-test-a", "3 · reset command");
const ok3 = r3.reply === "Fresh session started. Your saved investigations are untouched — send me anything suspicious.";

// 4 · greeting — LLM reply when AI works, deterministic copy when it
//     doesn't; either way it introduces Nox and creates no case
const r4 = await wa("hi", "live-test-a", "4 · greeting");
const ok4 =
  r4.intent === "greeting" &&
  !r4.case &&
  /i'?m nox|main nox|میں Nox/i.test(r4.reply) &&
  !/outside what i do|kaam se bahar/i.test(r4.reply);

// 4b · the reported bug: an Urdu-script greeting must never be answered
//     as "outside my field" — in any AI mode
const r4b = await wa("السلام علیکم", "live-test-a", "4b · Urdu-script greeting (the reported bug)");
const ok4b =
  r4b.intent === "greeting" &&
  /وعلیکم السلام|میں Nox/.test(r4b.reply) &&
  !/باہر|کام سے/.test(r4b.reply);

// 4c · Roman Urdu compound greeting detected as Roman Urdu (not English)
const r4c = await wa("Assalamualaikum", "live-test-a", "4c · Roman Urdu compound greeting");
const ok4c = r4c.lang === "ro" && r4c.intent === "greeting";

// 4d · described suspicious content without content → clarify, not a
//      junk investigation of the description itself
const r4d = await wa("Mujhe aik suspicious message mila hai", "live-test-a", "4d · described but not included → clarify");
const ok4d = r4d.intent === "clarify" && !r4d.case;

// 5 · Roman Urdu scam → Roman Urdu verdict (phone number → deterministic scan)
const r5 = await wa(
  "bhai yeh message aaya hai ke main lottery jeet gaya hoon, 5000 rupay processing fee bhejne ka kaha gaya hai, number 03001234567 se aaya, yeh scam hai?",
  "live-test-b",
  "5 · Roman Urdu lottery scam",
);
const ok5 = r5.lang === "ro" && r5.case && /Faisla|Risk/i.test(r5.reply);

// 6 · English long message on the SAME sender after Roman Urdu → English
const r6 = await wa(
  "Check this message for me please. The courier company says my parcel is held at customs and I need to pay a clearance fee of 2500 rupees to a personal wallet number today or the shipment goes back to the sender and is destroyed. It came from a random mobile number and the tracking link does not open. Is this normal?",
  "live-test-b",
  "6 · English message after Roman Urdu (language confidence)",
);
const ok6 = r6.lang === "en" && !/[۔ۃٹڈڑں]/.test(r6.reply) && r6.case;

// 7 · reset via "start over"
const r7 = await wa("start over", "live-test-b", "7 · start over command");
const ok7 = r7.reply.startsWith("Naya session") || r7.reply.startsWith("Fresh session");

// 8 · oversized text → transparent truncation
const BIG = ("URGENT: your account has been suspended, verify immediately. " +
  "Additional narrative filler about the suspended account and the verification deadline that keeps repeating. ").repeat(60);
const r8 = await wa(BIG, "live-test-c", "8 · oversized text → truncation notice");
const coverage = r8.case?.checks?.find((c) => c.name === "Input coverage");
const ok8 = r8.case && coverage && coverage.status === "error" && r8.reply.includes("not all checks could run");

// 9 · follow-up on the truncated case resolves to THAT case
const r9 = await wa("tell me more", "live-test-c", "9 · follow-up after truncation");
const ok9 = r9.case && r9.case.token === r8.case.token;

console.log("\n════════════════════════════════");
console.log("1 long-message bug fixed:      ", ok1 ? "PASS" : "FAIL");
console.log("2 fresh-not-cached repeat:     ", ok2 ? "PASS" : "FAIL");
console.log("3 reset command:               ", ok3 ? "PASS" : "FAIL");
console.log("4 greeting (any AI mode):      ", ok4 ? "PASS" : "FAIL");
console.log("4b Urdu greeting understood:   ", ok4b ? "PASS" : "FAIL");
console.log("4c compound greeting lang:     ", ok4c ? "PASS" : "FAIL");
console.log("4d described → clarify:        ", ok4d ? "PASS" : "FAIL");
console.log("5 Roman Urdu in/out:           ", ok5 ? "PASS" : "FAIL");
console.log("6 English after Roman:         ", ok6 ? "PASS" : "FAIL");
console.log("7 start over:                  ", ok7 ? "PASS" : "FAIL");
console.log("8 truncation transparency:     ", ok8 ? "PASS" : "FAIL");
console.log("9 follow-up resolves to case:  ", ok9 ? "PASS" : "FAIL");
