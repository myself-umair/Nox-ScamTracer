"use client";

import {
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
} from "recharts";
import type { ThreatCategory } from "@/lib/engine/types";
import { riskColor } from "./kit";

/** Six-axis threat profile radar (Deception / Urgency / … / Payload). */
export function ThreatRadar({
  categories,
  riskScore,
  height = 248,
}: {
  categories: ThreatCategory[];
  riskScore: number;
  height?: number;
}) {
  const color = riskColor(riskScore);
  // F16 · a text alternative for the chart: the same six values the
  // radar draws, as one readable sentence for screen readers (the SVG
  // itself stays aria-hidden so AT never announces empty geometry).
  const summary = categories
    .map((c) => `${c.subject} ${c.score} of 100`)
    .join(", ");
  return (
    <div style={{ height }} className="w-full">
      <p className="sr-only">
        Threat profile radar chart. Overall risk {riskScore} of 100. Scores by
        subject: {summary}.
      </p>
      <div aria-hidden className="h-full w-full">
        <ResponsiveContainer width="100%" height="100%">
          <RadarChart data={categories} outerRadius="72%" margin={{ top: 8, right: 8, bottom: 0, left: 8 }}>
            <PolarGrid stroke="#26262f" strokeWidth={1} />
            <PolarAngleAxis
              dataKey="subject"
              tick={{
                fill: "#9c9cad",
                fontSize: 9.5,
                fontFamily: "var(--font-mono)",
                letterSpacing: "0.04em",
              }}
            />
            <PolarRadiusAxis domain={[0, 100]} tick={false} axisLine={false} />
            <Radar
              dataKey="score"
              stroke={color}
              strokeWidth={2}
              fill={color}
              fillOpacity={0.22}
              isAnimationActive
              animationDuration={1100}
              animationBegin={250}
              dot={{ r: 2.5, fill: color, strokeWidth: 0 }}
            />
          </RadarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
