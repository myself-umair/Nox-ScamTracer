"use client";

import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type DragEvent,
} from "react";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ScanSearchIcon,
  MessageSquareIcon,
  LinkIcon,
  FileUpIcon,
  FileTextIcon,
  XIcon,
  Loader2Icon,
  ShieldQuestionIcon,
  FlaskConicalIcon,
  PaperclipIcon,
  CheckIcon,
} from "lucide-react";
import type { ScanResult } from "@/lib/engine/types";
import { EICAR_TEST_STRING } from "@/lib/eicar";
import { caseRef } from "@/lib/case-ref";
import { SectionHeading } from "./kit";
import { VerdictPanel } from "./verdict-panel";
import { toast } from "@/hooks/use-toast";

/* ── static map of every database the engine can query ── */
const ALL_DBS: { slug: string; name: string }[] = [
  { slug: "scamtracer-internal", name: "ScamTracer Intel" },
  { slug: "phishtank", name: "PhishTank" },
  { slug: "openphish", name: "OpenPhish" },
  { slug: "urlhaus", name: "URLhaus" },
  { slug: "spamhaus-dbl", name: "Spamhaus DBL" },
  { slug: "scamcallers", name: "ScamCallers" },
  { slug: "malwarebazaar", name: "MalwareBazaar" },
  { slug: "virustotal", name: "VirusTotal" },
  { slug: "dns-doh", name: "Google DNS" },
  { slug: "rdap", name: "RDAP" },
  { slug: "ipwhois", name: "ipwho.is" },
];

const STAGES = [
  { label: "INTAKE", note: "artifact received" },
  { label: "EXTRACTION", note: "indicators pulled" },
  { label: "INTEL", note: "databases queried" },
  { label: "HEURISTICS", note: "rules executed" },
  { label: "CORRELATION", note: "findings scored" },
  { label: "VERDICT", note: "issued from evidence" },
];

type Phase = "idle" | "scanning" | "done";
type DbState = "idle" | "querying" | "hit" | "clean" | "skipped" | "error";
interface LogLine {
  t: string;
  text: string;
  tone?: "hit" | "clean" | "warn";
}

const SAMPLES: Record<"message" | "link", { label: string; value: string }[]> = {
  message: [
    {
      label: "Lottery scam",
      value:
        "CONGRATULATIONS! You have been selected for the WhatsApp International Lottery. You've won $25,000! To claim your prize immediately, pay a $50 processing fee via gift card and reply with the code.",
    },
    {
      label: "Family impersonation",
      value:
        "Mum, this is my new number — I lost my phone. I'm in a bit of an emergency, can you send money right now? I'll explain later, please hurry.",
    },
    {
      label: "Phishing bait",
      value:
        "URGENT: Your account will be suspended within 24 hours. Verify your details immediately at http://paypal-secure-login.tk/verify or lose access forever.",
    },
    {
      label: "Casual chat",
      value: "Morning! Coffee at 10 at the usual place? Bring the projector cable if you can.",
    },
  ],
  link: [
    { label: "PayPal phish", value: "http://paypal-secure-login.tk/verify-account" },
    { label: "Malware drop", value: "http://update-service.win/flash-player.exe" },
    { label: "Bank verify", value: "http://wells-fargo-secure.top/login" },
    { label: "Clean site", value: "https://github.com" },
  ],
};


function stamp(t: number): string {
  const s = t / 1000;
  return `[${s.toFixed(2).padStart(5, "0")}]`;
}

export function ScanConsole() {
  const [phase, setPhase] = useState<Phase>("idle");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [tab, setTab] = useState<"message" | "link" | "file">("message");
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [dragOver, setDragOver] = useState(false);

  const [stageIdx, setStageIdx] = useState(-1);
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [dbStates, setDbStates] = useState<Record<string, DbState>>({});
  const [dbLatency, setDbLatency] = useState<Record<string, number>>({});

  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);
  const logRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const clearTimers = useCallback(() => {
    timers.current.forEach(clearTimeout);
    timers.current = [];
  }, []);

  useEffect(() => () => clearTimers(), [clearTimers]);

  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [logs]);

  function pushLog(text: string, tone?: LogLine["tone"]) {
    setLogs((l) => [...l, { t: stamp(performance.now() - t0Ref.current), text, tone }]);
  }

  const t0Ref = useRef(0);

  function applyResultDbs(dbs: ScanResult["databases"]) {
    const states: Record<string, DbState> = {};
    const latency: Record<string, number> = {};
    for (const db of dbs) {
      states[db.slug] = db.status;
      latency[db.slug] = db.latencyMs;
    }
    for (const db of ALL_DBS) {
      if (!(db.slug in states)) states[db.slug] = "skipped";
    }
    setDbStates(states);
    setDbLatency(latency);
  }

  async function runScan() {
    if (phase === "scanning") return;

    const isFile = tab === "file";
    if (isFile && !file) {
      toast({ title: "Attach a file first", description: "Drop any file — Nox will interrogate it." });
      return;
    }
    if (!isFile && !text.trim()) {
      toast({ title: "Nothing to investigate", description: "Paste a message, a link, or a phone number." });
      return;
    }
    if (isFile && file && file.size > 10 * 1024 * 1024) {
      toast({ title: "File too large", description: "The engine accepts artifacts up to 10 MB." });
      return;
    }

    clearTimers();
    setPhase("scanning");
    setResult(null);
    setStageIdx(1); // intake done, extraction in flight — real dispatch state
    setLogs([]);
    setDbStates({});
    setDbLatency({});
    t0Ref.current = performance.now();

    const inputLabel = isFile
      ? `file · ${file!.name} (${(file!.size / 1024).toFixed(1)} KB)`
      : `${text.trim().length} chars`;
    pushLog(`intake · artifact received (${inputLabel})`);
    pushLog("engine · investigation dispatched — intel + heuristics in flight");

    // pending DB chips flip to "querying" while the engine works —
    // real results replace every provisional state when they arrive
    ALL_DBS.forEach((db, i) => {
      timers.current.push(
        setTimeout(() => {
          setDbStates((s) => (s[db.slug] ? s : { ...s, [db.slug]: "querying" }));
        }, 200 + i * 90),
      );
    });

    /* the real fetch */
    let data: { ok: boolean; case?: ScanResult; message?: string };
    try {
      let res: Response;
      // F10 · bounded request — a hanging engine surfaces as a clean
      // network error instead of an eternal "investigating" phase.
      // 40s covers the route's own 30s execution budget plus transport.
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 40_000);
      try {
        if (isFile) {
          const fd = new FormData();
          fd.append("file", file!);
          res = await fetch("/api/scan", { method: "POST", body: fd, signal: ctrl.signal });
        } else {
          res = await fetch("/api/scan", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ input: text }),
            signal: ctrl.signal,
          });
        }
      } finally {
        clearTimeout(timer);
      }
      data = await res.json();
    } catch {
      data = { ok: false, message: "Network error — the engine did not respond in time." };
    }

    if (!data.ok || !data.case) {
      clearTimers();
      setPhase("idle");
      toast({
        title: "Investigation rejected",
        description: data.message ?? "The engine could not process this artifact.",
        variant: "destructive",
      });
      return;
    }

    /* real results — stream the actual per-database outcomes */
    setStageIdx(STAGES.length - 1); // everything through correlation done
    applyResultDbs(data.case.databases);
    for (const db of data.case.databases) {
      pushLog(
        `intel · ${db.name} → ${db.status === "hit" ? "HIT" : db.status.toUpperCase()} (${db.latencyMs}ms)${db.detail ? ` — ${db.detail}` : ""}`,
        db.status === "hit" ? "hit" : "clean",
      );
    }
    pushLog(
      `correlation · ${data.case.findings.length} findings → risk ${data.case.riskScore}/100`,
    );
    pushLog(
      `nox · verdict ready — case ${caseRef(data.case.token)} closed in ${(data.case.durationMs / 1000).toFixed(1)}s`,
      "warn",
    );

    /* brief beat so the log reads, then the reveal */
    const elapsed = performance.now() - t0Ref.current;
    const remaining = Math.max(0, 900 - elapsed);
    timers.current.push(
      setTimeout(() => {
        setStageIdx(STAGES.length);
        setResult(data.case!);
        setPhase("done");
      }, remaining),
    );
  }

  function reset() {
    clearTimers();
    setPhase("idle");
    setResult(null);
    setStageIdx(-1);
    setLogs([]);
    setDbStates({});
    setText("");
    setFile(null);
  }

  function onDrop(e: DragEvent) {
    e.preventDefault();
    setDragOver(false);
    const f = e.dataTransfer.files?.[0];
    if (f) attachFile(f);
  }

  function attachFile(f: File) {
    if (f.size > 10 * 1024 * 1024) {
      toast({ title: "File too large", description: "Maximum artifact size is 10 MB." });
      return;
    }
    setFile(f);
  }

  function makeEicar() {
    const blob = new Blob([EICAR_TEST_STRING], { type: "text/plain" });
    setFile(new File([blob], "invoice-eicar-test.txt", { type: "text/plain" }));
    toast({
      title: "EICAR test file armed",
      description: "The industry-standard antivirus test signature — completely harmless.",
    });
  }

  const scanning = phase === "scanning";

  return (
    <section id="console" className="relative mx-auto w-full max-w-6xl scroll-mt-20 px-5 py-24 sm:py-28">
      <SectionHeading
        kicker="THE CONSOLE"
        title={
          <>
            Run Nox&apos;s investigation{" "}
            <span className="text-glow-500">right here.</span>
          </>
        }
        sub="Same engine as the WhatsApp bot — nothing is mocked. Paste a message, a link or a phone number, or drop a file. Every artifact gets cross-examined against 11 live intelligence databases, then the deterministic engine issues the verdict."
      />

      <div className="card-hairline mt-10 rounded-2xl">
        {scanning ? (
          /* ── live pipeline console ── */
          <div className="p-5 sm:p-7">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="flex items-center gap-2.5 font-mono text-[11px] font-semibold tracking-[0.2em] text-glow-400">
                <span className="live-dot size-2 rounded-full bg-glow-500 text-glow-500" aria-hidden />
                SCAMTRACER ENGINE · RUNNING
              </p>
              <p className="font-mono text-[10px] tracking-[0.14em] text-nox-500">
                REAL ENGINE WORK IN FLIGHT — RESULTS ARE THE ENGINE&apos;S OWN
              </p>
            </div>

            {/* stage stepper */}
            <ol className="mt-6 flex items-start gap-1.5 overflow-x-auto pb-1 sm:gap-2">
              {STAGES.map((s, i) => {
                const done = stageIdx > i;
                const active = stageIdx === i;
                return (
                  <li key={s.label} className="flex min-w-[92px] flex-1 flex-col items-center">
                    <div className="flex w-full items-center">
                      <span
                        className={`h-px flex-1 ${i === 0 ? "bg-transparent" : done || active ? "bg-glow-500/50" : "bg-nox-700"}`}
                        aria-hidden
                      />
                      <span
                        className={`grid size-7 shrink-0 place-items-center rounded-full border font-mono text-[9px] font-bold transition-all duration-300 ${
                          done
                            ? "border-glow-500 bg-glow-500 text-nox-950"
                            : active
                              ? "live-dot border-glow-500 bg-glow-500/15 text-glow-400"
                              : "border-nox-600 bg-nox-850 text-nox-500"
                        }`}
                      >
                        {done ? <CheckIcon className="size-3.5" aria-hidden /> : i + 1}
                      </span>
                      <span
                        className={`h-px flex-1 ${i === STAGES.length - 1 ? "bg-transparent" : stageIdx > i ? "bg-glow-500/50" : "bg-nox-700"}`}
                        aria-hidden
                      />
                    </div>
                    <p
                      className={`mt-2 font-mono text-[9px] font-semibold tracking-[0.14em] ${
                        done || active ? "text-nox-200" : "text-nox-600"
                      }`}
                    >
                      {s.label}
                    </p>
                    <p
                      className={`mt-0.5 hidden text-center font-mono text-[8.5px] tracking-wide sm:block ${
                        active ? "text-glow-500/80" : "text-nox-600"
                      }`}
                    >
                      {s.note}
                    </p>
                  </li>
                );
              })}
            </ol>

            {/* streaming log */}
            <div
              ref={logRef}
              className="scanlines relative mt-6 h-44 overflow-y-auto rounded-xl border border-nox-700/70 bg-nox-950/90 p-4"
              aria-live="polite"
            >
              {logs.map((l, i) => (
                <p key={i} className="whitespace-pre-wrap font-mono text-[11px] leading-relaxed">
                  <span className="text-glow-500/80">{l.t}</span>{" "}
                  <span
                    className={
                      l.tone === "hit"
                        ? "text-verdict-malicious"
                        : l.tone === "clean"
                          ? "text-verdict-clean"
                          : l.tone === "warn"
                            ? "text-glow-300"
                            : "text-nox-300"
                    }
                  >
                    {l.text}
                  </span>
                </p>
              ))}
              <p className="term-cursor font-mono text-[11px] text-nox-500" />
            </div>

            {/* database chips */}
            <div className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4">
              {ALL_DBS.map((db) => {
                const st = dbStates[db.slug] ?? "idle";
                return (
                  <div
                    key={db.slug}
                    className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 transition-all duration-300 ${
                      st === "hit"
                        ? "border-verdict-malicious/50 bg-verdict-malicious/10"
                        : st === "clean"
                          ? "border-verdict-clean/30 bg-verdict-clean/6"
                          : st === "querying"
                            ? "border-glow-500/40 bg-glow-500/8"
                            : st === "skipped"
                              ? "border-nox-700/50 bg-nox-850/40 opacity-50"
                              : "border-nox-700/60 bg-nox-850/60"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span
                        className={`size-1.5 shrink-0 rounded-full ${
                          st === "hit"
                            ? "bg-verdict-malicious"
                            : st === "clean"
                              ? "bg-verdict-clean"
                              : st === "querying"
                                ? "live-dot bg-glow-500"
                                : st === "skipped"
                                  ? "bg-nox-600"
                                  : "bg-nox-600"
                        }`}
                        aria-hidden
                      />
                      <span className="truncate font-mono text-[10.5px] font-medium text-nox-300">
                        {db.name}
                      </span>
                    </span>
                    <span
                      className={`shrink-0 font-mono text-[9px] tabular-nums ${
                        st === "querying"
                          ? "text-glow-400"
                          : dbLatency[db.slug] !== undefined
                            ? "text-nox-500"
                            : "text-nox-600"
                      }`}
                    >
                      {st === "querying"
                        ? "···"
                        : dbLatency[db.slug] !== undefined
                          ? `${dbLatency[db.slug]}ms`
                          : st === "skipped"
                            ? "—"
                            : ""}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        ) : phase === "done" && result ? (
          <div className="p-5 sm:p-7">
            <VerdictPanel result={result} onReset={reset} />
          </div>
        ) : (
          /* ── intake form ── */
          <div className="p-5 sm:p-7">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
                <TabsList className="h-11 gap-1.5 bg-nox-850/80 p-1.5">
                  <TabsTrigger
                    value="message"
                    className="h-8 gap-2 px-4 font-mono text-[11px] tracking-[0.1em] data-[state=active]:bg-glow-500 data-[state=active]:text-nox-950"
                  >
                    <MessageSquareIcon className="size-3.5" aria-hidden />
                    MESSAGE
                  </TabsTrigger>
                  <TabsTrigger
                    value="link"
                    className="h-8 gap-2 px-4 font-mono text-[11px] tracking-[0.1em] data-[state=active]:bg-glow-500 data-[state=active]:text-nox-950"
                  >
                    <LinkIcon className="size-3.5" aria-hidden />
                    LINK
                  </TabsTrigger>
                  <TabsTrigger
                    value="file"
                    className="h-8 gap-2 px-4 font-mono text-[11px] tracking-[0.1em] data-[state=active]:bg-glow-500 data-[state=active]:text-nox-950"
                  >
                    <FileUpIcon className="size-3.5" aria-hidden />
                    FILE
                  </TabsTrigger>
                </TabsList>
              </Tabs>
              <p className="flex items-center gap-2 font-mono text-[10px] tracking-[0.14em] text-nox-500">
                <ShieldQuestionIcon className="size-3.5 text-glow-500/70" aria-hidden />
                PHONE NUMBERS & HASHES AUTO-DETECTED IN MESSAGE TAB
              </p>
            </div>

            <div className="mt-6">
              {tab === "file" ? (
                <div>
                  <div
                    role="button"
                    tabIndex={0}
                    aria-label="Drop a file to investigate"
                    onClick={() => fileInputRef.current?.click()}
                    onKeyDown={(e) => e.key === "Enter" && fileInputRef.current?.click()}
                    onDragOver={(e) => {
                      e.preventDefault();
                      setDragOver(true);
                    }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={onDrop}
                    className={`focus-glow flex min-h-[180px] cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition-all ${
                      dragOver
                        ? "border-glow-500 bg-glow-500/10"
                        : "border-nox-600 bg-nox-850/40 hover:border-nox-550 hover:bg-nox-850/70"
                    }`}
                  >
                    <input
                      ref={fileInputRef}
                      type="file"
                      className="sr-only"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        if (f) attachFile(f);
                        e.target.value = "";
                      }}
                    />
                    {file ? (
                      <div className="flex w-full max-w-md items-center gap-4 rounded-xl border border-nox-600/70 bg-nox-850/90 p-4 text-left">
                        <span className="grid size-12 shrink-0 place-items-center rounded-lg bg-glow-500/12 text-glow-500 ring-1 ring-glow-500/30">
                          <FileTextIcon className="size-5" aria-hidden />
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-[14px] font-semibold text-nox-100">
                            {file.name}
                          </p>
                          <p className="mt-0.5 font-mono text-[10.5px] text-nox-500">
                            {(file.size / 1024).toFixed(1)} KB · {file.type || "unknown type"} ·
                            ready for interrogation
                          </p>
                        </div>
                        <button
                          type="button"
                          aria-label="Remove file"
                          onClick={(e) => {
                            e.stopPropagation();
                            setFile(null);
                          }}
                          className="grid size-8 shrink-0 place-items-center rounded-lg border border-nox-600/70 text-nox-400 transition hover:border-verdict-malicious/50 hover:text-verdict-malicious"
                        >
                          <XIcon className="size-4" aria-hidden />
                        </button>
                      </div>
                    ) : (
                      <>
                        <span className="grid size-14 place-items-center rounded-2xl bg-glow-500/10 text-glow-500 ring-1 ring-glow-500/30">
                          <FileUpIcon className="size-6" aria-hidden />
                        </span>
                        <p className="mt-4 text-[15px] font-semibold text-nox-200">
                          Drop the suspicious file here
                        </p>
                        <p className="mt-1.5 text-[13px] text-nox-500">
                          Any format up to 10 MB — hashed, signature-scanned and run
                          through VirusTotal-class engines
                        </p>
                      </>
                    )}
                  </div>
                  <div className="mt-4 flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={makeEicar}
                      className="inline-flex items-center gap-2 rounded-full border border-verdict-malicious/40 bg-verdict-malicious/8 px-3.5 py-1.5 font-mono text-[10.5px] font-semibold tracking-wide text-verdict-malicious transition hover:bg-verdict-malicious/15"
                    >
                      <FlaskConicalIcon className="size-3.5" aria-hidden />
                      ARM EICAR TEST FILE
                    </button>
                    <span className="font-mono text-[10px] text-nox-500">
                      harmless industry-standard AV test signature — expect a MALICIOUS verdict
                    </span>
                  </div>
                </div>
              ) : (
                <div>
                  <textarea
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                    placeholder={
                      tab === "link"
                        ? "Paste the link — e.g. http://paypal-secure-login.tk/verify"
                        : "Paste the message, phone number or hash — Nox will pull the indicators out…"
                    }
                    rows={4}
                    maxLength={4000}
                    className="focus-glow w-full resize-none rounded-xl border border-nox-600/70 bg-nox-950/70 p-4 font-mono text-[13px] leading-relaxed text-nox-100 placeholder:text-nox-600"
                  />
                  <div className="mt-4 flex flex-wrap items-center gap-2">
                    <span className="mr-1 flex items-center gap-1.5 font-mono text-[9.5px] tracking-[0.16em] text-nox-500">
                      <PaperclipIcon className="size-3" aria-hidden />
                      TRY:
                    </span>
                    {SAMPLES[tab].map((s) => (
                      <button
                        key={s.label}
                        type="button"
                        onClick={() => setText(s.value)}
                        className="rounded-full border border-nox-600/70 bg-nox-850/60 px-3 py-1.5 font-mono text-[10.5px] font-medium text-nox-300 transition hover:border-glow-500/40 hover:bg-glow-500/10 hover:text-glow-300"
                      >
                        {s.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="mt-6 flex flex-wrap items-center justify-between gap-4 border-t border-nox-700/50 pt-5">
              <p className="font-mono text-[10px] tracking-[0.14em] text-nox-500">
                {tab === "file"
                  ? "STATIC AV · HASH INTEL · VIRUSTOTAL"
                  : `${text.length}/4000 CHARS · 11 DATABASES ON RETAINER`}
              </p>
              <Button
                onClick={runScan}
                size="lg"
                className="h-[52px] bg-glow-500 px-8 font-display text-[14px] font-bold tracking-wide text-nox-950 shadow-[0_8px_32px_rgba(255,178,36,0.3)] hover:bg-glow-400"
              >
                <ScanSearchIcon className="size-4.5" aria-hidden />
                RUN INVESTIGATION
              </Button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
