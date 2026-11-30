import type { Metadata, Viewport } from "next";
import { Space_Grotesk, Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { Toaster } from "@/components/ui/toaster";

const display = Space_Grotesk({
  variable: "--font-display-base",
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
});

const inter = Inter({
  variable: "--font-sans-base",
  subsets: ["latin"],
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-mono-base",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "Nox · ScamTracer — Send anything suspicious. Get a verdict with proof.",
  description:
    "Nox is a detective cat powered by the ScamTracer engine. Forward suspicious links, messages, numbers or files — Nox interrogates 11 intelligence databases and returns an evidence-backed verdict anyone can understand.",
  keywords: [
    "scam checker",
    "WhatsApp scam bot",
    "phishing detector",
    "ScamTracer",
    "Nox",
    "threat investigation",
    "link safety check",
    "file scanner",
  ],
  authors: [{ name: "Umair Jamal" }],
  icons: {
    icon: [{ url: "/logo.png", type: "image/png", sizes: "512x512" }],
    apple: [{ url: "/logo.png" }],
  },
  openGraph: {
    title: "Nox · ScamTracer",
    description:
      "Scams hide in the dark. Nox doesn't. Evidence-backed scam verdicts on WhatsApp and web.",
    siteName: "Nox · ScamTracer",
    type: "website",
  },
};

export const viewport: Viewport = {
  themeColor: "#090b0f",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body
        className={`${display.variable} ${inter.variable} ${jetbrainsMono.variable} antialiased bg-nox-950 text-nox-100 font-sans`}
      >
        {children}
        <Toaster />
      </body>
    </html>
  );
}
