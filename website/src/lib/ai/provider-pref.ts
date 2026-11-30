"use client";

// ── ScamTracer · AI provider preference (client) ────────────────────
// Tiny localStorage-backed store shared by the WhatsApp demo panel and
// the war-room status card. Values are provider ids only — model ids
// never reach the client. The selected provider is sent with each chat
// request and reorders the backend failover chain for that turn; the
// chain itself still fails over on real request outcomes, so a bad
// selection can never take the product down.

export type PrefProvider = "auto" | "gemini" | "groq" | "glm";

const STORAGE_KEY = "nox-ai-provider";
const CHANGE_EVENT = "nox-ai-provider-changed";

export const PREF_LABELS: Record<PrefProvider, string> = {
  auto: "Auto",
  gemini: "Gemini",
  groq: "Groq",
  glm: "GLM",
};

export function getPreferredProvider(): PrefProvider {
  if (typeof window === "undefined") return "auto";
  const v = window.localStorage.getItem(STORAGE_KEY);
  return v === "gemini" || v === "groq" || v === "glm" ? v : "auto";
}

export function setPreferredProvider(p: PrefProvider): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(STORAGE_KEY, p);
  window.dispatchEvent(new Event(CHANGE_EVENT));
}

export function onProviderPrefChange(cb: (p: PrefProvider) => void): () => void {
  if (typeof window === "undefined") return () => undefined;
  const handler = () => cb(getPreferredProvider());
  window.addEventListener(CHANGE_EVENT, handler);
  return () => window.removeEventListener(CHANGE_EVENT, handler);
}
