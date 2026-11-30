// ── ScamTracer · EICAR standard test signature ───────────────────────
// The canonical 68-byte EICAR antivirus test string, shared by the
// web console and the WhatsApp simulator so both arm the exact same
// test file (previously each component kept its own copy — F12).
// Safe by design: it matches no real malware; scanners flag it purely
// as a test signature.

export const EICAR_TEST_STRING =
  "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/** Build the standard EICAR test file object for upload flows. */
export function eicarTestFile(): File {
  const blob = new Blob([EICAR_TEST_STRING], { type: "text/plain" });
  return new File([blob], "invoice-eicar-test.txt", { type: "text/plain" });
}
