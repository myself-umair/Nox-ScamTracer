import { UpperDock } from "@/components/nox/dock";
import { Hero } from "@/components/nox/hero";
import { FeedMarquee } from "@/components/nox/marquee";
import { ScanConsole } from "@/components/nox/console";
import { WhatsAppDemo } from "@/components/nox/whatsapp-demo";
import { WarRoom } from "@/components/nox/warroom";
import { Creator } from "@/components/nox/creator";
import { NoxFooter } from "@/components/nox/footer";

export default function Home() {
  return (
    <div className="grain flex min-h-[100dvh] flex-col bg-nox-950">
      <UpperDock />
      <main className="flex-1">
        <Hero />
        <FeedMarquee />
        <ScanConsole />
        <WhatsAppDemo />
        <WarRoom />
        <Creator />
      </main>
      <NoxFooter />
    </div>
  );
}
