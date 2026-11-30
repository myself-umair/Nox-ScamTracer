import Image from "next/image";
import {
  GithubIcon,
  GlobeIcon,
  LinkedinIcon,
  MailIcon,
} from "lucide-react";

const NAVIGATE = [
  { href: "#console", label: "Scan Console", hint: "Investigate a link, message, number or file" },
  { href: "#whatsapp", label: "WhatsApp Bot", hint: "Chat with Nox where scams arrive" },
  { href: "#warroom", label: "War Room", hint: "Live engine telemetry and case files" },
  { href: "#creator", label: "Creator", hint: "The human behind the cat" },
];

const CONNECT = [
  {
    href: "https://github.com/myself-umair/Nox-ScamTracer",
    label: "GitHub",
    handle: "myself-umair/Nox-ScamTracer",
    icon: GithubIcon,
    external: true,
  },
  {
    href: "https://www.linkedin.com/in/myself-umair/",
    label: "LinkedIn",
    handle: "in/myself-umair",
    icon: LinkedinIcon,
    external: true,
  },
  {
    href: "https://umairjamal.vercel.app",
    label: "Portfolio",
    handle: "umairjamal.vercel.app",
    icon: GlobeIcon,
    external: true,
  },
  {
    href: "mailto:umairjamal@proton.me",
    label: "Email",
    handle: "umairjamal@proton.me",
    icon: MailIcon,
    external: false,
  },
];

export function NoxFooter() {
  return (
    <footer className="relative mt-auto border-t border-white/[0.08] bg-nox-950">
      {/* faint lime aurora, purely decorative */}
      <div
        aria-hidden
        className="pointer-events-none absolute -top-40 left-1/2 -z-10 h-72 w-[42rem] -translate-x-1/2 rounded-full bg-glow-500/[0.05] blur-3xl"
      />

      <div className="mx-auto w-full max-w-7xl px-5 pb-28 pt-14 sm:pb-14">
        <div className="grid gap-12 lg:grid-cols-[1.5fr_1fr_1fr]">
          {/* ── brand ── */}
          <div>
            <div className="flex items-center gap-4">
              <div className="relative size-16 shrink-0 overflow-hidden rounded-2xl bg-nox-850 shadow-[0_0_0_1px_rgba(198,255,61,0.22),0_14px_40px_-14px_rgba(198,255,61,0.28)]">
                <Image
                  src="/nox/sticker-detective.png"
                  alt="Nox, the ScamTracer detective cat, inspecting a clue through his magnifying glass"
                  fill
                  sizes="64px"
                  className="object-cover"
                />
              </div>
              <div className="leading-tight">
                <p className="font-display text-2xl font-bold tracking-tight text-nox-100">
                  NOX<span className="text-glow-500">.</span>
                </p>
                <p className="mt-0.5 font-mono text-[11px] font-medium tracking-[0.28em] text-nox-300">
                  SCAMTRACER ENGINE
                </p>
              </div>
            </div>
            <p className="mt-5 max-w-md text-[15px] leading-relaxed text-nox-300">
              Forward anything suspicious — a link, a message, a phone number
              or a file. Nox interrogates it across intel databases and live
              network checks, then returns a verdict backed by evidence.
              Never a guess.
            </p>
            <p className="mt-4 text-sm text-nox-400">
              Built by{" "}
              <a
                href="https://www.linkedin.com/in/myself-umair/"
                target="_blank"
                rel="noopener noreferrer"
                className="font-semibold text-glow-400 underline-offset-4 transition hover:text-glow-300 hover:underline"
              >
                Umair Jamal
              </a>
              , aspiring SOC Analyst.
            </p>
          </div>

          {/* ── navigate ── */}
          <nav aria-label="Footer navigation">
            <p className="font-mono text-[11px] font-semibold tracking-[0.22em] text-nox-400">
              NAVIGATE
            </p>
            <ul className="mt-5 space-y-4">
              {NAVIGATE.map((l) => (
                <li key={l.href}>
                  <a href={l.href} className="group block">
                    <span className="text-[15px] font-semibold text-nox-200 transition group-hover:text-glow-400">
                      {l.label}
                    </span>
                    <span className="mt-0.5 block text-[13px] leading-snug text-nox-400 transition group-hover:text-nox-300">
                      {l.hint}
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          </nav>

          {/* ── connect ── */}
          <nav aria-label="Footer links">
            <p className="font-mono text-[11px] font-semibold tracking-[0.22em] text-nox-400">
              CONNECT
            </p>
            <ul className="mt-5 space-y-3">
              {CONNECT.map((l) => (
                <li key={l.label}>
                  <a
                    href={l.href}
                    {...(l.external
                      ? { target: "_blank", rel: "noopener noreferrer" }
                      : {})}
                    className="group flex items-center gap-3 rounded-xl border border-transparent px-3 py-2.5 transition hover:border-white/[0.08] hover:bg-white/[0.04]"
                  >
                    <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-nox-800 text-nox-300 ring-1 ring-white/[0.08] transition group-hover:bg-glow-500/10 group-hover:text-glow-400 group-hover:ring-glow-500/25">
                      <l.icon className="size-4" aria-hidden />
                    </span>
                    <span className="min-w-0 leading-tight">
                      <span className="block text-[14px] font-semibold text-nox-200">
                        {l.label}
                      </span>
                      <span className="block truncate text-[12.5px] text-nox-400">
                        {l.handle}
                      </span>
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          </nav>
        </div>

        {/* ── bottom bar ── */}
        <div className="mt-14 flex flex-col gap-4 border-t border-white/[0.08] pt-7 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-[13.5px] text-nox-300">
            © {new Date().getFullYear()} Umair Jamal · Nox — ScamTracer.
            Every clue matters, every scam leaves a trace.
          </p>
          <p className="flex shrink-0 items-center gap-2.5">
            <span className="rounded-full border border-glow-500/25 bg-glow-500/[0.08] px-3.5 py-1.5 font-mono text-[11px] font-semibold tracking-[0.14em] text-glow-400">
              ENGINE v2.1
            </span>
            <span className="font-mono text-[11px] tracking-[0.14em] text-nox-400">
              EVIDENCE-FIRST VERDICTS
            </span>
          </p>
        </div>
      </div>
    </footer>
  );
}
