// ── ScamTracer · shared engine exit type ───────────────────────────
// Declared here so the orchestrator and the file pipeline can share it
// without a circular import. Re-exported from the engine index.

import type { ScanResult } from "./types";

export type ScanExit =
  | { ok: true; case: ScanResult }
  | {
      ok: false;
      status: "needs_clarification" | "unsupported" | "rejected" | "too_large";
      message: string;
    };
