import type { Metadata } from "next";
import localFont from "next/font/local";
import { notFound } from "next/navigation";
import { decodeXray, readingTime, xrayHeadline, xrayType } from "@promptsonar/core";
import { ShareCard } from "./ShareCard";

const b612 = localFont({
  src: [
    { path: "../../../../assets/B612-Regular.woff", weight: "400" },
    { path: "../../../../assets/B612-Bold.woff", weight: "700" },
  ],
});

type Props = { params: Promise<{ code: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const card = decodeXray((await params).code);
  if (!card) return { title: "Card not found" };
  const title = xrayHeadline(card);
  const description = "See what the skills your AI agent has installed add up to. Runs on your machine: npx xray-my-agent";
  return {
    title: { absolute: title },
    description,
    openGraph: { title, description, type: "website" },
    twitter: { card: "summary_large_image", title, description },
    robots: { index: false },
  };
}

const link = "underline decoration-[#2458a8]/40 underline-offset-4 hover:decoration-[#2458a8]";

export default async function XrayPage({ params }: Props) {
  const { code } = await params;
  const card = decodeXray(code);
  if (!card) notFound();
  const type = xrayType(card);
  const counted: Array<[string, string]> = [
    ["Skills", "A skill is a folder of instructions an AI agent can follow. The scan covers every skill installed for the agents on a computer, unless it is pointed at one folder."],
    ["Words", "Every word in each skill’s SKILL.md and in the files it sends the agent to. The rest of the folder is left out, and an identical copy counts once."],
    ["Include commands", "The skill contains shell commands or code, or asks for a shell. Many good skills do. Whether your agent may run them depends on its settings, which this doesn’t count."],
    ["Mention the web, mention passwords", "Found by searching the skill’s text and code for web requests, and for words like “API key” and “password”."],
    ["War and Peace", "587,287 words in English. Counts vary a little between translations."],
  ];
  return (
    <main className={`${b612.className} min-h-screen bg-[#f8fafb] text-[#17233f]`}>
      <div className="mx-auto max-w-[1040px] px-5 pb-20 pt-6 sm:px-8 sm:pt-10">
        <img src={`/x/${code}/opengraph-image`} alt={`${xrayHeadline(card)} ${card.skills} skills, ${card.canRun} include commands or code, ${card.online} mention the web, ${card.keys} mention passwords or keys.`} width={1200} height={630} className="-mx-3 h-auto w-[calc(100%+1.5rem)] max-w-none sm:mx-0 sm:w-full" />

        <div className="mt-8 grid gap-12 border-t border-[#17233f]/15 pt-10 md:grid-cols-[1fr_1.15fr] md:gap-16">
          <section>
            <h1 className="text-2xl font-bold tracking-tight">{type.name}</h1>
            <p className="mt-3 leading-relaxed">{type.line} Reading every instruction would take {readingTime(card.words)}.</p>
            <ShareCard code={code} headline={xrayHeadline(card)} />
          </section>

          <section>
            <h2 className="text-lg font-bold">How it’s counted</h2>
            <p className="mt-3 leading-relaxed">A small program opens the files and counts. No AI is involved, so the same files always give the same numbers.</p>
            <dl className="mt-6 space-y-5">
              {counted.map(([term, meaning]) => (
                <div key={term}>
                  <dt className="font-bold">{term}</dt>
                  <dd className="mt-1 leading-relaxed text-[#17233f]/80">{meaning}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-8 leading-relaxed text-[#17233f]/80">
              The code is open: <a className={link} href="https://github.com/meghal86/promptsonar/blob/main/packages/cli/src/xray.ts">read how it counts</a>, or see <a className={link} href="https://github.com/meghal86/promptsonar/blob/main/benchmarks/skills/what-skills-contain.md">what we found in 1,010 published skills</a>. Anyone can type numbers into a card link, so treat a stranger’s card as their word.
            </p>
          </section>
        </div>
      </div>
    </main>
  );
}
