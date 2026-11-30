"use client";

import { useEffect, useRef } from "react";
import Image from "next/image";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import {
  GraduationCapIcon,
  LinkedinIcon,
  MailIcon,
  GlobeIcon,
  MapPinIcon,
  ShieldCheckIcon,
  FingerprintIcon,
  SearchIcon,
  FolderSearchIcon,
  RadarIcon,
  ArrowUpRightIcon,
} from "lucide-react";

const INTERESTS = [
  { icon: ShieldCheckIcon, label: "Cybersecurity & Security Operations" },
  { icon: RadarIcon, label: "Threat Intelligence" },
  { icon: SearchIcon, label: "Cyber Threat Investigation" },
  { icon: FolderSearchIcon, label: "Digital Forensics" },
  { icon: FingerprintIcon, label: "Open-Source Intelligence (OSINT)" },
];

const LINKS = [
  {
    icon: LinkedinIcon,
    label: "LinkedIn",
    handle: "in/myself-umair",
    href: "https://www.linkedin.com/in/myself-umair/",
  },
  {
    icon: GlobeIcon,
    label: "Portfolio",
    handle: "umairjamal.vercel.app",
    href: "https://umairjamal.vercel.app",
  },
  {
    icon: MailIcon,
    label: "Email",
    handle: "umairjamal@proton.me",
    href: "mailto:umairjamal@proton.me",
  },
];

export function Creator() {
  const root = useRef<HTMLElement>(null);

  useEffect(() => {
    // reduced-motion users get the content instantly, no scroll animation
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    gsap.registerPlugin(ScrollTrigger);
    const ctx = gsap.context(() => {
      gsap.from(".creator-reveal", {
        y: 42,
        opacity: 0,
        duration: 0.9,
        ease: "power3.out",
        stagger: 0.1,
        scrollTrigger: { trigger: root.current, start: "top 76%" },
      });
      gsap.from(".creator-card", {
        y: 64,
        rotateX: 8,
        opacity: 0,
        duration: 1.1,
        ease: "power4.out",
        scrollTrigger: { trigger: root.current, start: "top 68%" },
      });
    }, root);
    return () => ctx.revert();
  }, []);

  return (
    <section
      id="creator"
      ref={root}
      className="relative scroll-mt-24 overflow-hidden border-t border-white/[0.05] bg-nox-900/30 py-24 sm:py-28"
    >
      <div aria-hidden className="absolute inset-0 -z-10">
        <div className="aurora right-[10%] top-[8%] size-[440px] bg-cobalt-500/12" />
        <div className="aurora left-[6%] bottom-[6%] size-[380px] bg-glow-500/7 [animation-delay:-7s]" />
      </div>

      <div className="mx-auto grid w-full max-w-7xl grid-cols-1 items-center gap-14 px-5 lg:grid-cols-[1fr_0.9fr]">
        {/* ── copy ── */}
        <div>
          <p className="creator-reveal glass-chip inline-flex items-center gap-2.5 rounded-full px-4 py-2 font-mono text-xs font-semibold tracking-[0.18em] text-nox-300">
            <GraduationCapIcon className="size-4 text-glow-500" aria-hidden />
            THE HUMAN BEHIND THE CAT
          </p>

          <h2 className="creator-reveal mt-6 font-display text-[clamp(2rem,4.4vw,3.2rem)] font-bold leading-[1.06] tracking-tight text-nox-100">
            Every detective has a maker.
            <span className="block text-gradient-lime nox-glow-text">Meet Umair Jamal.</span>
          </h2>

          <p className="creator-reveal mt-5 max-w-xl text-lg leading-relaxed text-nox-300">
            Nox&apos;s creator is a <span className="font-semibold text-nox-100">college student</span> and{" "}
            <span className="font-semibold text-nox-100">cybersecurity enthusiast</span> from Pakistan,
            working toward his goal of becoming a{" "}
            <span className="font-semibold text-glow-500">SOC Analyst</span>. He built ScamTracer to
            make digital threat investigation accessible to everyone — because every scam leaves a
            trace, and everyone deserves to see it.
          </p>

          <ul className="creator-reveal mt-8 grid gap-3 sm:grid-cols-2">
            {INTERESTS.map((i) => (
              <li
                key={i.label}
                className="glass-chip flex items-center gap-3 rounded-2xl px-4 py-3 text-[15px] font-medium text-nox-200"
              >
                <i.icon className="size-5 shrink-0 text-cobalt-300" aria-hidden />
                {i.label}
              </li>
            ))}
          </ul>

          <div className="creator-reveal mt-9 flex flex-wrap gap-3.5">
            {LINKS.map((l) => (
              <a
                key={l.label}
                href={l.href}
                target="_blank"
                rel="noopener noreferrer"
                className="glass-chip group flex items-center gap-3 rounded-2xl px-5 py-3.5 transition hover:border-cobalt-400/50 hover:bg-cobalt-500/12"
              >
                <l.icon className="size-5 text-cobalt-300 transition group-hover:text-cobalt-400" aria-hidden />
                <span className="leading-tight">
                  <span className="block text-sm font-semibold text-nox-100">{l.label}</span>
                  <span className="block text-[13px] text-nox-400">{l.handle}</span>
                </span>
                <ArrowUpRightIcon
                  className="size-4 text-nox-500 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-glow-400"
                  aria-hidden
                />
              </a>
            ))}
          </div>
        </div>

        {/* ── profile card ── */}
        <div className="creator-card relative mx-auto w-full max-w-md lg:mx-0">
          <div
            aria-hidden
            className="pointer-events-none absolute -inset-8 rounded-[3rem] bg-glow-500/8 blur-3xl"
          />
          <div className="glass-deep relative overflow-hidden rounded-[2rem] p-7">
            {/* the maker's avatar — illustrated portrait, neon-lit */}
            <div className="scan-sweep relative mx-auto size-36 overflow-hidden rounded-[1.6rem] ring-2 ring-cobalt-500/35">
              <Image
                src="/nox/maker-avatar.png"
                alt="Illustrated avatar of Umair Jamal, the creator of Nox"
                fill
                sizes="144px"
                priority={false}
                className="object-cover"
              />
              <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-nox-950/90 to-transparent px-2 pb-1.5 pt-6">
                <span className="block text-center font-mono text-[9px] tracking-[0.3em] text-glow-500/90">
                  THE MAKER
                </span>
              </div>
            </div>

            <h3 className="mt-5 text-center font-display text-2xl font-bold tracking-tight text-nox-100">
              Umair Jamal
            </h3>
            <p className="mt-1 text-center text-[15px] font-medium text-glow-400">
              Cybersecurity Enthusiast · Aspiring SOC Analyst
            </p>

            <dl className="mt-6 space-y-3 rounded-2xl bg-black/25 p-5 text-[15px]">
              {[
                ["Location", "Pakistan"],
                ["Current role", "College Student"],
                ["Career aspiration", "SOC Analyst"],
                ["Project", "Creator of ScamTracer"],
              ].map(([k, v]) => (
                <div key={k} className="flex items-center justify-between gap-4">
                  <dt className="text-nox-400">{k}</dt>
                  <dd className="text-right font-semibold text-nox-100">{v}</dd>
                </div>
              ))}
            </dl>

            <div className="mt-6 flex items-center gap-3 rounded-2xl border border-glow-500/25 bg-glow-500/[0.07] px-5 py-4">
              <MapPinIcon className="size-5 shrink-0 text-glow-500" aria-hidden />
              <p className="text-sm leading-snug text-nox-300">
                Continuously learning, building practical security projects, and working toward a
                career defending people from digital threats.
              </p>
            </div>

            <p className="mt-5 text-center font-mono text-xs tracking-[0.16em] text-nox-500">
              NOX&apos;S NOTE — &ldquo;HE TAUGHT ME EVERY TRICK I KNOW.&rdquo;
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
