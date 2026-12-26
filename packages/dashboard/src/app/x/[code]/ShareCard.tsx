"use client";

import { useState } from "react";

const COMMAND = "npx xray-my-agent";
const button = "rounded-xl border border-slate-700 px-4 py-2.5 text-sm font-semibold text-slate-100 transition hover:border-slate-400";

export function ShareCard({ code, headline }: { code: string; headline: string }) {
  const [copied, setCopied] = useState<string | null>(null);
  const url = `https://promptsonar.vercel.app/x/${code}`;
  const text = `${headline} I've never read them. What does yours add up to?`;
  const copy = async (value: string, label: string) => {
    try { await navigator.clipboard.writeText(value); setCopied(label); } catch { setCopied(null); }
  };
  return (
    <>
      <button type="button" onClick={() => copy(COMMAND, "command")} className="mt-3 flex w-full items-center justify-between rounded-xl bg-teal-300 px-5 py-4 text-left font-mono text-lg font-bold text-slate-950 transition hover:bg-teal-200">
        <span>{COMMAND}</span>
        <span className="font-sans text-sm">{copied === "command" ? "Copied" : "Copy"}</span>
      </button>
      <h2 className="mt-6 text-lg font-bold">Is this your card? Share it</h2>
      <div className="mt-3 flex flex-wrap gap-3">
        <a className={button} target="_blank" rel="noreferrer" href={`https://x.com/intent/post?text=${encodeURIComponent(text)}&url=${encodeURIComponent(url)}`}>Post on X</a>
        <a className={button} target="_blank" rel="noreferrer" href={`https://www.linkedin.com/sharing/share-offsite/?url=${encodeURIComponent(url)}`}>LinkedIn</a>
        <a className={button} href={`/x/${code}/opengraph-image`} download="my-ai-agent.png">Download image</a>
        <button type="button" className={button} onClick={() => copy(`${text} ${url}`, "post")}>{copied === "post" ? "Copied" : "Copy post"}</button>
      </div>
    </>
  );
}
