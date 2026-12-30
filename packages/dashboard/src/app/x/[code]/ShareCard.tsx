"use client";

import { useState } from "react";

const COMMAND = "npx xray-my-agent";
const action = "font-bold text-[#2458a8] underline decoration-[#2458a8]/40 underline-offset-4 hover:decoration-[#2458a8] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#2458a8]";

export function ShareCard({ code, headline }: { code: string; headline: string }) {
  const [copied, setCopied] = useState<string | null>(null);
  const url = `https://promptsonar.vercel.app/x/${code}`;
  const text = `${headline} What’s in yours?`;
  const copy = async (value: string, label: string) => {
    try { await navigator.clipboard.writeText(value); setCopied(label); } catch { setCopied(null); }
  };
  return (
    <>
      <h2 className="mt-10 text-lg font-bold">Scan your own agent</h2>
      <button type="button" onClick={() => copy(COMMAND, "command")} className="mt-3 flex w-full items-center justify-between gap-4 rounded-md bg-[#2458a8] px-5 py-4 text-left text-lg font-bold text-white hover:bg-[#1c4687] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#2458a8]">
        <span>{COMMAND}</span>
        <span className="text-sm font-normal" aria-live="polite">{copied === "command" ? "Copied" : "Copy"}</span>
      </button>
      <p className="mt-3 text-sm leading-relaxed text-[#17233f]/80">Paste it into a terminal, in any folder: it covers every skill on your computer. Add a dot (<code>npx xray-my-agent .</code>) for one project only. Needs Node.js 20. Nothing is uploaded, and a card link holds only the counts, never skill names.</p>

      <h2 className="mt-10 text-lg font-bold">Share this card</h2>
      <div className="mt-3 flex flex-wrap gap-x-6 gap-y-3">
        <a className={action} target="_blank" rel="noreferrer" href={`https://x.com/intent/post?text=${encodeURIComponent(text)}&url=${encodeURIComponent(url)}`}>Post on X</a>
        <a className={action} target="_blank" rel="noreferrer" href={`https://www.linkedin.com/sharing/share-offsite/?url=${encodeURIComponent(url)}`}>Post on LinkedIn</a>
        <a className={action} href={`/x/${code}/opengraph-image`} download="my-ai-agent.png">Download image</a>
        <button type="button" className={action} onClick={() => copy(`${text} ${url}`, "post")}>{copied === "post" ? "Post copied" : "Copy post"}</button>
      </div>
    </>
  );
}
