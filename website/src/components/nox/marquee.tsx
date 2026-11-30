import { NoxMark } from "./dock";

// Feeds wired into the engine — HONEST labels (F02): the number is the
// TRUE size of the engine's local seeded mirror (seed.ts), not the
// upstream public corpus. The three network sources are queried live
// per scan. VirusTotal is live only while VT_API_KEY is configured;
// otherwise it answers from the same local mirror.
const FEEDS = [
  { name: "PhishTank", records: "mirror · 10 entries" },
  { name: "OpenPhish", records: "mirror · 5 entries" },
  { name: "URLhaus", records: "mirror · 5 entries" },
  { name: "Spamhaus DBL", records: "mirror · 4 entries" },
  { name: "MalwareBazaar", records: "mirror · 6 entries" },
  { name: "VirusTotal", records: "live w/ key · mirror fallback" },
  { name: "ScamCallers", records: "mirror · 4 entries" },
  { name: "Google DNS", records: "live DoH checks" },
  { name: "RDAP Registry", records: "live WHOIS+" },
  { name: "ipwho.is", records: "live ASN intel" },
  { name: "ScamTracer Intel DB", records: "mirror · 4 entries" },
];

function Row({ "aria-hidden": ariaHidden }: { "aria-hidden"?: boolean } = {}) {
  return (
    <div className="flex shrink-0 items-center" aria-hidden={ariaHidden}>
      {FEEDS.map((f) => (
        <span key={f.name} className="flex items-center">
          <span className="flex items-center gap-2.5 px-7 py-3.5">
            <NoxMark className="size-3.5 text-glow-500/80" />
            <span className="font-mono text-[13px] font-semibold tracking-[0.14em] text-nox-200">
              {f.name.toUpperCase()}
            </span>
            <span className="font-mono text-xs tracking-[0.1em] text-nox-500">
              {f.records.toUpperCase()}
            </span>
          </span>
          <span className="size-1 rounded-full bg-glow-500/50" aria-hidden />
        </span>
      ))}
    </div>
  );
}

export function FeedMarquee() {
  return (
    <section
      aria-label="Intel feeds wired into the engine"
      // F16 · the moving strip is pausable: hover OR keyboard focus
      // (tab to this region) pauses the animation — WCAG 2.2.2. The
      // content itself is decorative and duplicated rows are hidden
      // from assistive tech, so no keyboard traps are introduced.
      tabIndex={0}
      className="marquee-pausable relative border-y border-nox-700/50 bg-nox-900/40 outline-none focus-visible:ring-1 focus-visible:ring-glow-500/40"
    >
      <div className="pointer-events-none absolute inset-y-0 left-0 z-10 w-24 bg-gradient-to-r from-nox-950 to-transparent" />
      <div className="pointer-events-none absolute inset-y-0 right-0 z-10 w-24 bg-gradient-to-l from-nox-950 to-transparent" />
      <div className="overflow-hidden py-0.5">
        <div className="marquee-track">
          <Row />
          <Row aria-hidden />
        </div>
      </div>
    </section>
  );
}
