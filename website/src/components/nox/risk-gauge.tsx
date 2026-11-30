"use client";

import { useEffect, useRef, useState } from "react";
import { VERDICT_STYLE, riskColor } from "./kit";
import type { Verdict } from "@/lib/engine/types";

/**
 * 270° sweep risk gauge. Score animates in with GSAP;
 * arc + counter move together.
 */
export function RiskGauge({
  score,
  verdict,
  size = 224,
}: {
  score: number;
  verdict: Verdict;
  size?: number;
}) {
  const pathRef = useRef<SVGPathElement>(null);
  const numRef = useRef<HTMLSpanElement>(null);
  const [display, setDisplay] = useState(0);
  const color = riskColor(score);

  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setDisplay(score);
      return;
    }
    let tween: { kill: () => void } | undefined;
    (async () => {
      const { gsap } = await import("gsap");
      const counter = { v: 0 };
      tween = gsap.to(counter, {
        v: score,
        duration: 1.6,
        ease: "power3.out",
        delay: 0.35,
        onUpdate: () => setDisplay(Math.round(counter.v)),
      });
      if (pathRef.current) {
        gsap.fromTo(
          pathRef.current,
          { strokeDashoffset: 100 },
          {
            strokeDashoffset: 100 - score,
            duration: 1.7,
            ease: "power3.out",
            delay: 0.35,
          },
        );
      }
    })();
    return () => tween?.kill();
  }, [score]);

  const stroke = 13;
  const r = 84;
  const cx = 100;
  const cy = 100;
  const deg = (a: number) => (a * Math.PI) / 180;
  const x = (a: number) => cx + r * Math.cos(deg(a));
  const y = (a: number) => cy + r * Math.sin(deg(a));
  // from 135° (bottom-left) clockwise through the top to 45° (bottom-right)
  const arc = `M ${x(135).toFixed(2)} ${y(135).toFixed(2)} A ${r} ${r} 0 1 1 ${x(45).toFixed(2)} ${y(45).toFixed(2)}`;

  const style = VERDICT_STYLE[verdict];

  return (
    <div className="flex flex-col items-center">
      <div className="relative" style={{ width: size, height: size }}>
        <svg viewBox="0 0 200 200" className="h-full w-full -rotate-0">
          {/* track */}
          <path
            d={arc}
            fill="none"
            stroke="#1d1d25"
            strokeWidth={stroke}
            strokeLinecap="round"
          />
          {/* ticks */}
          {[135, 202.5, 270, 337.5, 45].map((a) => {
            const r1 = r + 12;
            const r2 = r + 17;
            return (
              <line
                key={a}
                x1={cx + r1 * Math.cos(deg(a))}
                y1={cy + r1 * Math.sin(deg(a))}
                x2={cx + r2 * Math.cos(deg(a))}
                y2={cy + r2 * Math.sin(deg(a))}
                stroke="#383845"
                strokeWidth={2}
                strokeLinecap="round"
              />
            );
          })}
          {/* progress */}
          <path
            ref={pathRef}
            d={arc}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
            pathLength={100}
            strokeDasharray={100}
            strokeDashoffset={100}
            style={{ filter: `drop-shadow(0 0 10px ${color}66)` }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pb-2">
          <div className="flex items-baseline gap-1">
            <span
              ref={numRef}
              className="font-display text-[54px] font-extrabold leading-none tabular-nums"
              style={{ color }}
            >
              {display}
            </span>
            <span className="font-mono text-[12px] font-medium text-nox-500">
              /100
            </span>
          </div>
          <span className="mt-1 font-mono text-[9.5px] tracking-[0.24em] text-nox-500">
            RISK SCORE
          </span>
        </div>
      </div>
      <div
        className={`mt-1 rounded-md border px-3 py-1 font-mono text-[10px] font-bold tracking-[0.2em] ${style.border} ${style.bg} ${style.text}`}
      >
        {verdict === "malicious"
          ? "MALICIOUS"
          : verdict === "likely_scam"
            ? "LIKELY SCAM"
            : verdict === "suspicious"
              ? "SUSPICIOUS"
              : verdict === "no_known_threat"
                ? "NO KNOWN THREAT"
                : "INCONCLUSIVE"}
      </div>
    </div>
  );
}
