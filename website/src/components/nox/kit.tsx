"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import type {
  DatabaseStatus,
  InputType,
  Severity,
  Verdict,
} from "@/lib/engine/types";

/* ── Verdict design tokens ─────────────────────────────── */

export const VERDICT_STYLE: Record<
  Verdict,
  { text: string; border: string; bg: string; dot: string; glow: string }
> = {
  malicious: {
    text: "text-verdict-malicious",
    border: "border-verdict-malicious/60",
    bg: "bg-verdict-malicious/10",
    dot: "bg-verdict-malicious",
    glow: "shadow-[0_0_44px_-8px_rgba(255,59,48,0.55)]",
  },
  likely_scam: {
    text: "text-verdict-scam",
    border: "border-verdict-scam/60",
    bg: "bg-verdict-scam/10",
    dot: "bg-verdict-scam",
    glow: "shadow-[0_0_44px_-8px_rgba(255,106,61,0.5)]",
  },
  suspicious: {
    text: "text-verdict-suspicious",
    border: "border-verdict-suspicious/60",
    bg: "bg-verdict-suspicious/10",
    dot: "bg-verdict-suspicious",
    glow: "shadow-[0_0_44px_-8px_rgba(255,178,36,0.45)]",
  },
  no_known_threat: {
    text: "text-verdict-clean",
    border: "border-verdict-clean/50",
    bg: "bg-verdict-clean/10",
    dot: "bg-verdict-clean",
    glow: "shadow-[0_0_44px_-8px_rgba(52,211,153,0.4)]",
  },
  inconclusive: {
    text: "text-verdict-inconclusive",
    border: "border-verdict-inconclusive/50",
    bg: "bg-verdict-inconclusive/10",
    dot: "bg-verdict-inconclusive",
    glow: "shadow-[0_0_44px_-8px_rgba(148,163,184,0.35)]",
  },
};

export const SEVERITY_STYLE: Record<Severity, { text: string; bg: string; dot: string }> = {
  critical: { text: "text-verdict-malicious", bg: "bg-verdict-malicious/12", dot: "bg-verdict-malicious" },
  high: { text: "text-verdict-scam", bg: "bg-verdict-scam/12", dot: "bg-verdict-scam" },
  medium: { text: "text-verdict-suspicious", bg: "bg-verdict-suspicious/12", dot: "bg-verdict-suspicious" },
  low: { text: "text-nox-300", bg: "bg-nox-600/40", dot: "bg-nox-400" },
  info: { text: "text-nox-400", bg: "bg-nox-600/30", dot: "bg-nox-500" },
};

export const DB_STATUS_STYLE: Record<
  DatabaseStatus,
  { label: string; text: string; bg: string; dot: string; pulse?: boolean }
> = {
  hit: {
    label: "HIT",
    text: "text-verdict-malicious",
    bg: "bg-verdict-malicious/12 border-verdict-malicious/40",
    dot: "bg-verdict-malicious",
    pulse: true,
  },
  clean: {
    label: "CLEAN",
    text: "text-verdict-clean",
    bg: "bg-verdict-clean/10 border-verdict-clean/30",
    dot: "bg-verdict-clean",
  },
  skipped: {
    label: "SKIP",
    text: "text-nox-500",
    bg: "bg-nox-700/40 border-nox-600/50",
    dot: "bg-nox-500",
  },
  error: {
    label: "ERR",
    text: "text-verdict-suspicious",
    bg: "bg-verdict-suspicious/10 border-verdict-suspicious/30",
    dot: "bg-verdict-suspicious",
  },
};

export const INPUT_TYPE_META: Record<InputType, { label: string; icon: string }> = {
  url: { label: "LINK", icon: "link" },
  domain: { label: "DOMAIN", icon: "globe" },
  ip: { label: "IP", icon: "network" },
  phone: { label: "PHONE", icon: "phone" },
  hash: { label: "HASH", icon: "fingerprint" },
  message: { label: "MESSAGE", icon: "message" },
  file: { label: "FILE", icon: "file" },
};

export function riskColor(score: number): string {
  if (score >= 90) return "#ff3b30";
  if (score >= 70) return "#ff6a3d";
  if (score >= 40) return "#ffb224";
  if (score >= 25) return "#94a3b8";
  return "#34d399";
}

/* ── GSAP scroll reveal ────────────────────────────────── */

export function Reveal({
  children,
  className,
  delay = 0,
  y = 26,
  as: Tag = "div",
}: {
  children: ReactNode;
  className?: string;
  delay?: number;
  y?: number;
  as?: "div" | "section" | "header" | "article" | "li";
}) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    let ctx: { revert: () => void } | undefined;
    let cancelled = false;
    (async () => {
      const { gsap } = await import("gsap");
      const { ScrollTrigger } = await import("gsap/ScrollTrigger");
      if (cancelled) return;
      gsap.registerPlugin(ScrollTrigger);
      ctx = gsap.context(() => {
        gsap.fromTo(
          el,
          { autoAlpha: 0, y },
          {
            autoAlpha: 1,
            y: 0,
            duration: 0.9,
            delay,
            ease: "power3.out",
            scrollTrigger: { trigger: el, start: "top 88%", once: true },
          },
        );
      }, el);
    })();
    return () => {
      cancelled = true;
      ctx?.revert();
    };
  }, [delay, y]);

  return (
    <Tag ref={ref as never} className={className}>
      {children}
    </Tag>
  );
}

/* ── Animated counter ──────────────────────────────────── */

export function CountUp({
  to,
  duration = 1.6,
  suffix = "",
  prefix = "",
  decimals = 0,
  className,
}: {
  to: number;
  duration?: number;
  suffix?: string;
  prefix?: string;
  decimals?: number;
  className?: string;
}) {
  const ref = useRef<HTMLSpanElement>(null);
  const [display, setDisplay] = useState(0);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;

    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setDisplay(to);
      return;
    }

    let tween: { kill: () => void } | undefined;
    let cancelled = false;
    (async () => {
      const { gsap } = await import("gsap");
      if (cancelled) return;
      const counter = { v: 0 };
      tween = gsap.to(counter, {
        v: to,
        duration,
        ease: "power2.out",
        onUpdate: () => setDisplay(counter.v),
      });
    })();
    return () => {
      cancelled = true;
      tween?.kill();
    };
  }, [to, duration]);

  return (
    <span ref={ref} className={className}>
      {prefix}
      {display.toFixed(decimals)}
      {suffix}
    </span>
  );
}

/* ── Section heading ───────────────────────────────────── */

export function SectionHeading({
  kicker,
  title,
  sub,
  align = "left",
}: {
  kicker: string;
  title: ReactNode;
  sub?: string;
  align?: "left" | "center";
}) {
  return (
    <div className={align === "center" ? "mx-auto max-w-2xl text-center" : "max-w-2xl"}>
      <p className="flex items-center gap-2.5 font-mono text-xs font-semibold tracking-[0.22em] text-glow-500">
        {align === "center" && <span className="h-px w-8 bg-glow-500/50" aria-hidden />}
        {kicker}
        <span className="h-px w-8 bg-glow-500/50" aria-hidden />
      </p>
      <h2 className="mt-4 font-display text-[clamp(1.9rem,4.2vw,3rem)] font-bold leading-[1.04] tracking-tight text-nox-100">
        {title}
      </h2>
      {sub && <p className="mt-4 text-base leading-relaxed text-nox-300">{sub}</p>}
    </div>
  );
}
