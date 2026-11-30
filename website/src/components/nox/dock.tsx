"use client";

import { useEffect, useState } from "react";
import {
  CatIcon,
  MessageCircleIcon,
  RadarIcon,
  SquareTerminalIcon,
  UserRoundIcon,
} from "lucide-react";
import { Button } from "@/components/ui/button";

export function NoxMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 40 40" fill="none" className={className} aria-hidden>
      <circle cx="17" cy="17" r="11.5" stroke="currentColor" strokeWidth="2.6" />
      <line x1="25.5" y1="25.5" x2="34" y2="34" stroke="currentColor" strokeWidth="3.4" strokeLinecap="round" />
      <ellipse cx="17" cy="20.2" rx="4.1" ry="3.4" fill="currentColor" opacity="0.9" />
      <circle cx="11.9" cy="15.1" r="1.9" fill="currentColor" opacity="0.9" />
      <circle cx="16.9" cy="13.2" r="1.9" fill="currentColor" opacity="0.9" />
      <circle cx="21.9" cy="15.3" r="1.9" fill="currentColor" opacity="0.9" />
    </svg>
  );
}

const LINKS = [
  { href: "#console", label: "Console" },
  { href: "#whatsapp", label: "WhatsApp Bot" },
  { href: "#warroom", label: "War Room" },
  { href: "#creator", label: "Creator" },
];

// compact labels for the mobile bottom bar — no wrapping, ever
const BAR_LINKS = [
  { href: "#console", label: "Console", icon: SquareTerminalIcon },
  { href: "#whatsapp", label: "WhatsApp", icon: MessageCircleIcon },
  { href: "#warroom", label: "War Room", icon: RadarIcon },
  { href: "#creator", label: "Creator", icon: UserRoundIcon },
];

function useScrollSpy() {
  const [active, setActive] = useState<string>("");

  useEffect(() => {
    const ids = LINKS.map((l) => l.href.slice(1));
    const observer = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) setActive(e.target.id);
        }
      },
      { rootMargin: "-38% 0px -55% 0px" },
    );
    for (const id of ids) {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    }
    return () => observer.disconnect();
  }, []);

  return active;
}

export function UpperDock() {
  const active = useScrollSpy();
  const [scrolled, setScrolled] = useState(false);
  // honest health state — probed once against the engine's own API
  const [engine, setEngine] = useState<"checking" | "online" | "offline">("checking");

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    let alive = true;
    const probe = async () => {
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 6000);
        const res = await fetch("/api/stats", { signal: ctrl.signal, cache: "no-store" });
        clearTimeout(t);
        if (!alive) return;
        setEngine(res.ok ? "online" : "offline");
      } catch {
        if (alive) setEngine("offline");
      }
    };
    void probe();
    return () => {
      alive = false;
    };
  }, []);

  return (
    <>
      {/* ── static top bar (always present) ── */}
      <header
        className={`fixed inset-x-0 top-0 z-50 transition-all duration-500 ${
          scrolled ? "border-b border-white/[0.06] bg-nox-950/75" : "bg-transparent"
        } backdrop-blur-2xl`}
      >
        <div className="mx-auto flex h-16 w-full max-w-7xl items-center justify-between gap-4 px-5">
          <a href="#top" className="group flex items-center gap-3">
            <span className="glass-chip grid size-10 place-items-center rounded-2xl text-glow-500 transition group-hover:scale-105">
              <NoxMark className="size-5.5" />
            </span>
            <span className="leading-none">
              <span className="block font-display text-lg font-bold tracking-tight text-nox-100">
                NOX<span className="text-glow-500">.</span>
              </span>
              <span className="mt-0.5 block font-mono text-[11px] tracking-[0.3em] text-nox-500">
                SCAMTRACER
              </span>
            </span>
          </a>

          <nav className="hidden items-center gap-1 md:flex" aria-label="Primary">
            {LINKS.map((l) => (
              <a
                key={l.href}
                href={l.href}
                className={`dock-item rounded-xl px-4 py-2 text-[15px] font-medium ${
                  active === l.href.slice(1)
                    ? "active"
                    : "text-nox-400 hover:bg-white/[0.06] hover:text-nox-100"
                }`}
              >
                {l.label}
              </a>
            ))}
          </nav>

          <div className="flex items-center gap-3">
            <div
              className="glass-chip hidden items-center gap-2.5 rounded-full px-4 py-2 lg:flex"
              title="Live probe of the engine's stats API"
            >
              <span
                className={`size-2 rounded-full ${engine === "online" ? "live-dot ok bg-verdict-clean text-verdict-clean" : engine === "offline" ? "bg-verdict-malicious text-verdict-malicious" : "bg-nox-500"}`}
                aria-hidden
              />
              <span className="font-mono text-xs tracking-[0.16em] text-nox-300">
                {engine === "online" ? "ENGINE ONLINE" : engine === "offline" ? "ENGINE UNREACHABLE" : "ENGINE…"}
              </span>
            </div>
            <Button
              asChild
              size="lg"
              className="hidden bg-cobalt-500 text-white shadow-[0_10px_36px_-10px_rgba(49,91,255,0.75)] hover:bg-cobalt-400 sm:inline-flex"
            >
              <a href="#whatsapp">
                <CatIcon className="size-4.5" aria-hidden />
                Chat with Nox
              </a>
            </Button>
          </div>
        </div>
      </header>

      {/* ── mobile bottom navigation bar ── */}
      {/* App-style fixed bar: never overlaps mid-page content like the old
          floating dock did, opaque enough to stay readable over any section. */}
      <nav
        aria-label="Mobile navigation"
        className="glass-deep fixed inset-x-0 bottom-0 z-50 border-x-0 border-b-0 md:hidden"
      >
        <div
          className="mx-auto grid max-w-lg grid-cols-4 px-2 pt-1.5"
          style={{ paddingBottom: "max(0.375rem, env(safe-area-inset-bottom))" }}
        >
          {BAR_LINKS.map((l) => {
            const isActive = active === l.href.slice(1);
            return (
              <a
                key={l.href}
                href={l.href}
                aria-current={isActive ? "true" : undefined}
                className={`dock-item flex flex-col items-center gap-1 rounded-xl px-1 py-1.5 ${
                  isActive ? "active" : "text-nox-300 hover:text-nox-100"
                }`}
              >
                <l.icon className="size-5" aria-hidden />
                <span className="text-[10px] font-semibold leading-none tracking-wide">
                  {l.label}
                </span>
              </a>
            );
          })}
        </div>
      </nav>
    </>
  );
}
