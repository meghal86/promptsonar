import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { decodeXray, readingTime, xrayHeadline, xrayType } from "@promptsonar/core";
import { ShareCard } from "./ShareCard";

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

export default async function XrayPage({ params }: Props) {
  const { code } = await params;
  const card = decodeXray(code);
  if (!card) notFound();
  const type = xrayType(card);
  return (
    <main className="min-h-screen bg-[#0b1120] px-4 py-10 text-slate-100">
      <div className="mx-auto flex max-w-3xl flex-col gap-8">
        <img src={`/x/${code}/opengraph-image`} alt={`${xrayHeadline(card)} ${card.skills} skills, ${card.canRun} can run commands, ${card.online} go online, ${card.keys} mention passwords or keys.`} width={1200} height={630} className="h-auto w-full rounded-2xl border border-slate-800" />
        <div>
          <h1 className="text-2xl font-bold">{type.name}</h1>
          <p className="mt-1 text-slate-300">{type.line} Reading all its instructions would take {readingTime(card.words)}.</p>
        </div>

        <section className="rounded-2xl bg-slate-900 p-6">
          <h2 className="text-lg font-bold">Get yours</h2>
          <ShareCard code={code} headline={xrayHeadline(card)} />
          <p className="mt-4 text-sm leading-relaxed text-slate-400">
            Needs Node.js 20. It looks at the skills installed for Claude Code, Codex, Gemini, Cursor, Copilot, OpenCode, OpenClaw and Hermes, and checks them for known-bad patterns. Everything stays on your computer. A card link holds only the counts you see here: no names, no findings.
          </p>
        </section>

        <p className="text-sm text-slate-400">
          Skills run with your permissions, and hardly anyone reads them. We looked inside 1,010 published ones:{" "}
          <a className="underline underline-offset-4 hover:text-white" href="https://github.com/meghal86/promptsonar/blob/main/benchmarks/skills/what-skills-contain.md">61% contain commands or code</a>.
          {" "}Free and open source: <a className="underline underline-offset-4 hover:text-white" href="https://github.com/meghal86/promptsonar">PromptSonar on GitHub</a>. Numbers on a shared card are not verified.
        </p>
      </div>
    </main>
  );
}
