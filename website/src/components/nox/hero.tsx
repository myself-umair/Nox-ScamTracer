"use client";

import { useEffect, useRef } from "react";
import Image from "next/image";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import {
  ArrowDownIcon,
  CatIcon,
  DatabaseIcon,
  FileSearchIcon,
  ShieldCheckIcon,
  SparklesIcon,
} from "lucide-react";
import { Button } from "@/components/ui/button";

function useUtcClock() {
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    const tick = () => {
      if (ref.current) {
        const d = new Date();
        ref.current.textContent =
          `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}:${String(d.getUTCSeconds()).padStart(2, "0")}`;
      }
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);
  return ref;
}

// honest capabilities — every number maps to something the engine does
const STATS = [
  { icon: DatabaseIcon, value: "11", label: "intel sources cross-checked" },
  { icon: ShieldCheckIcon, value: "40+", label: "deterministic scam rules" },
  { icon: FileSearchIcon, value: "5", label: "artifact types investigated" },
];

export function Hero() {
  const root = useRef<HTMLElement>(null);
  const clockRef = useUtcClock();

  useEffect(() => {
    // respect users who prefer reduced motion — skip entrance + parallax
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    gsap.registerPlugin(ScrollTrigger);
    const ctx = gsap.context(() => {
      const tl = gsap.timeline({ defaults: { ease: "power3.out" } });
      tl.from(".hero-kicker", { y: 24, opacity: 0, duration: 0.7 })
        .from(".hero-line", { y: 56, opacity: 0, duration: 0.9, stagger: 0.12 }, "-=0.35")
        .from(".hero-sub", { y: 28, opacity: 0, duration: 0.8 }, "-=0.45")
        .from(".hero-cta > *", { y: 22, opacity: 0, duration: 0.6, stagger: 0.1 }, "-=0.5")
        .from(".hero-stat", { y: 26, opacity: 0, duration: 0.7, stagger: 0.1 }, "-=0.4")
        .from(
          ".hero-frame",
          { x: 64, opacity: 0, scale: 0.94, duration: 1.1, ease: "power4.out" },
          "-=1.0",
        )
        .from(
          ".hero-chip",
          { y: 18, opacity: 0, scale: 0.8, duration: 0.55, stagger: 0.09, ease: "back.out(2)" },
          "-=0.55",
        );

      // gentle parallax on the portrait while scrolling past
      gsap.to(".hero-frame", {
        y: -48,
        ease: "none",
        scrollTrigger: { trigger: root.current, start: "top top", end: "bottom top", scrub: 0.6 },
      });
    }, root);
    return () => ctx.revert();
  }, []);

  return (
    <section
      id="top"
      ref={root}
      className="relative overflow-hidden pb-20 pt-32 sm:pt-36 lg:pb-28 lg:pt-40"
    >
      {/* ── ambient background ── */}
      <div aria-hidden className="absolute inset-0 -z-10">
        <div className="aurora left-[-12%] top-[-8%] size-[560px] bg-cobalt-500/22" />
        <div className="aurora right-[-10%] top-[16%] size-[480px] bg-glow-500/10 [animation-delay:-6s]" />
        <div className="aurora bottom-[-22%] left-[32%] size-[520px] bg-cobalt-700/18 [animation-delay:-3s]" />
        {/* dot grid */}
        <div
          className="absolute inset-0 opacity-[0.5]"
          style={{
            backgroundImage:
              "radial-gradient(rgba(137,147,164,0.16) 1px, transparent 1px)",
            backgroundSize: "30px 30px",
            maskImage: "radial-gradient(ellipse 90% 70% at 50% 0%, black 35%, transparent 75%)",
            WebkitMaskImage: "radial-gradient(ellipse 90% 70% at 50% 0%, black 35%, transparent 75%)",
          }}
        />
      </div>

      <div className="mx-auto grid w-full max-w-7xl grid-cols-1 items-center gap-14 px-5 lg:grid-cols-[1.05fr_0.95fr] lg:gap-8">
        {/* ── copy ── */}
        <div className="max-w-2xl">
          <p className="hero-kicker glass-chip inline-flex items-center gap-2.5 rounded-full px-4 py-2">
            <SparklesIcon className="size-4 text-glow-500" aria-hidden />
            <span className="font-mono text-xs font-semibold tracking-[0.18em] text-nox-300">
              AI DETECTIVE · LIVE THREAT INTEL
            </span>
            <span className="hidden font-mono text-xs tracking-[0.12em] text-nox-500 tabular-nums sm:inline">
              <span ref={clockRef}>--:--:--</span> UTC
            </span>
          </p>

          <h1 className="mt-7 font-display text-[clamp(2.6rem,6.2vw,4.6rem)] font-bold leading-[1.02] tracking-tight">
            <span className="hero-line block text-nox-100">Scams hide in</span>
            <span className="hero-line block text-gradient nox-glow-text">the dark. Nox doesn&apos;t.</span>
          </h1>

          <p className="hero-sub mt-6 max-w-xl text-lg leading-relaxed text-nox-300">
            Forward anything suspicious to <span className="font-semibold text-nox-100">Nox</span> — a
            link, a message, a phone number, a file. His ScamTracer engine cross-checks{" "}
            <span className="font-semibold text-glow-500">11 intelligence sources</span> and{" "}
            <span className="font-semibold text-cobalt-300">runs 40+ scam-pattern rules</span>, then replies
            with a verdict <em className="not-italic font-semibold text-nox-100">and the proof behind it</em> —
            in plain language anyone can read.
          </p>

          <div className="hero-cta mt-9 flex flex-wrap items-center gap-4">
            <Button
              asChild
              size="lg"
              className="h-13 bg-cobalt-500 px-7 text-base font-semibold text-white shadow-[0_16px_48px_-12px_rgba(49,91,255,0.85)] transition hover:bg-cobalt-400 hover:shadow-[0_16px_56px_-10px_rgba(49,91,255,0.95)]"
            >
              <a href="#whatsapp">
                <CatIcon className="size-5" aria-hidden />
                Meet Nox on WhatsApp
              </a>
            </Button>
            <Button
              asChild
              size="lg"
              variant="outline"
              className="glass-chip h-13 border-white/12 px-7 text-base font-semibold text-nox-200 hover:border-glow-500/40 hover:bg-glow-500/10 hover:text-glow-300"
            >
              <a href="#console">
                <FileSearchIcon className="size-5" aria-hidden />
                Run a scan
              </a>
            </Button>
          </div>

          <dl className="mt-11 grid max-w-lg grid-cols-3 gap-3">
            {STATS.map((s) => (
              <div key={s.label} className="hero-stat glass-chip rounded-2xl px-4 py-3.5">
                <s.icon className="size-5 text-glow-500" aria-hidden />
                {/* F12 · valid <dl> ordering: dt (term) BEFORE dd (value) */}
                <dt className="mt-2 font-display text-2xl font-bold tracking-tight text-nox-100">
                  {s.value}
                </dt>
                <dd className="mt-0.5 text-[13px] leading-snug text-nox-400">{s.label}</dd>
              </div>
            ))}
          </dl>
        </div>

        {/* ── portrait ── */}
        <div className="relative mx-auto w-full max-w-[420px] lg:max-w-none">
          <div className="hero-frame relative">
            <div
              aria-hidden
              className="absolute -inset-8 rounded-[3rem] bg-cobalt-500/16 blur-3xl"
            />
            <div className="glass-deep relative overflow-hidden rounded-[2.2rem] p-3">
              <div className="scan-sweep relative overflow-hidden rounded-[1.7rem]">
                <Image
                  src="/nox/nox-hero-neon.png"
                  alt="Nox — the cyber detective cat holding a glowing magnifying glass over a city of screens"
                  width={900}
                  height={1200}
                  priority
                  className="h-auto w-full object-cover"
                />
                <div
                  aria-hidden
                  className="absolute inset-0 bg-gradient-to-t from-nox-950/72 via-transparent to-transparent"
                />
              </div>

              {/* verdict HUD strip — illustrative case, clearly labeled */}
              <div className="absolute inset-x-6 bottom-6 flex items-center justify-between gap-3">
                <div className="glass flex items-center gap-3 rounded-2xl px-4 py-2.5">
                  <span className="live-dot danger size-2 rounded-full bg-verdict-malicious text-verdict-malicious" aria-hidden />
                  <div className="leading-tight">
                    <p className="font-mono text-[10px] font-bold tracking-[0.14em] text-verdict-malicious">
                      SAMPLE CASE · LIKELY SCAM
                    </p>
                    <p className="mt-0.5 text-[13px] text-nox-300">
                      paypal-secure-login.tk — PhishTank hit
                    </p>
                  </div>
                </div>
                <div className="glass grid size-14 shrink-0 place-items-center rounded-2xl">
                  <span className="font-display text-lg font-bold text-nox-100">
                    84<span className="text-glow-500">/100</span>
                  </span>
                </div>
              </div>
            </div>

            {/* floating evidence chips — sample intel the engine actually queries */}
            <div className="hero-chip floaty glass absolute -left-4 top-10 flex items-center gap-2.5 rounded-2xl px-4 py-2.5 [--tilt:-4deg] sm:-left-8">
              <DatabaseIcon className="size-4.5 text-cobalt-300" aria-hidden />
              <div className="leading-tight">
                <p className="text-sm font-semibold text-nox-100">PhishTank</p>
                <p className="font-mono text-[11px] tracking-wide text-verdict-malicious">31,207 indexed URLs</p>
              </div>
            </div>
            <div className="hero-chip floaty glass absolute -right-3 top-1/3 flex items-center gap-2.5 rounded-2xl px-4 py-2.5 [--tilt:3deg] [animation-delay:-2.4s] sm:-right-7">
              <ShieldCheckIcon className="size-4.5 text-glow-500" aria-hidden />
              <div className="leading-tight">
                <p className="text-sm font-semibold text-nox-100">VirusTotal</p>
                <p className="font-mono text-[11px] tracking-wide text-nox-400">70+ engines when keyed</p>
              </div>
            </div>
            <div className="hero-chip floaty glass absolute -left-2 bottom-16 flex items-center gap-2.5 rounded-2xl px-4 py-2.5 [--tilt:2deg] [animation-delay:-1.2s] sm:-left-6">
              <FileSearchIcon className="size-4.5 text-cobalt-300" aria-hidden />
              <div className="leading-tight">
                <p className="text-sm font-semibold text-nox-100">SHA-256 intel</p>
                <p className="font-mono text-[11px] tracking-wide text-nox-400">MalwareBazaar · VT mirror</p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="mt-16 flex justify-center lg:mt-20">
        <a
          href="#console"
          className="group flex flex-col items-center gap-2 text-nox-500 transition hover:text-glow-500"
          aria-label="Scroll to the scan console"
        >
          <span className="font-mono text-xs tracking-[0.28em]">INVESTIGATE</span>
          <span className="glass-chip grid size-11 place-items-center rounded-full transition group-hover:scale-110">
            <ArrowDownIcon className="size-4.5 animate-bounce" aria-hidden />
          </span>
        </a>
      </div>
    </section>
  );
}
