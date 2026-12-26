import { readFile } from "node:fs/promises";
import path from "node:path";
import { ImageResponse } from "next/og";
import { bookComparison, decodeXray, readingTime, xrayType } from "@promptsonar/core";

export const runtime = "nodejs";
export const alt = "What an AI agent's installed skills add up to";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

// Inter (SIL Open Font License), Latin subset. Without it the card still renders.
async function fonts() {
  try {
    const load = (weight: string) => readFile(path.join(process.cwd(), "assets", `Inter-${weight}.otf`));
    const [bold, medium] = await Promise.all([load("Bold"), load("Medium")]);
    return [{ name: "Inter", data: bold, weight: 700 as const }, { name: "Inter", data: medium, weight: 400 as const }];
  } catch {
    return undefined;
  }
}

const n = (value: number) => value.toLocaleString("en-US");

// The preview people see when a card is shared. Drawn from counts only.
export default async function Image({ params }: { params: Promise<{ code: string }> }) {
  const card = decodeXray((await params).code) || { skills: 0, canRun: 0, online: 0, keys: 0, words: 0, codeLines: 0, mcpServers: 0 };
  const book = bookComparison(card.words);
  const stats: Array<[string, string]> = [
    [n(card.skills), card.skills === 1 ? "skill installed" : "skills installed"],
    [n(card.canRun), "can run commands"],
    [n(card.online), "go online"],
    [n(card.keys), "mention passwords or keys"],
  ];
  return new ImageResponse(
    (
      <div style={{ width: "100%", height: "100%", display: "flex", flexDirection: "column", justifyContent: "space-between", background: "#0b1120", color: "#f8fafc", padding: "54px 64px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 26, color: "#5eead4", letterSpacing: 4 }}>
          <span>MY AI AGENT, X-RAYED</span>
          <span style={{ color: "#94a3b8", letterSpacing: 0 }}>{xrayType(card).name}</span>
        </div>
        <div style={{ display: "flex", flexDirection: "column" }}>
          <div style={{ display: "flex", alignItems: "baseline", fontSize: 132, fontWeight: 700, letterSpacing: -5, lineHeight: 1 }}>{n(card.words)}</div>
          <div style={{ display: "flex", fontSize: 40, color: "#cbd5e1", marginTop: 14 }}>words of instructions it follows</div>
          <div style={{ display: "flex", fontSize: 40, color: "#fde047", marginTop: 6 }}>{book ? `That's ${book}.` : `That takes ${readingTime(card.words)} to read.`}</div>
        </div>
        <div style={{ display: "flex", justifyContent: "space-between" }}>
          {stats.map(([value, label]) => (
            <div key={label} style={{ display: "flex", flexDirection: "column" }}>
              <span style={{ fontSize: 58, fontWeight: 700 }}>{value}</span>
              <span style={{ fontSize: 23, color: "#94a3b8" }}>{label}</span>
            </div>
          ))}
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", borderTop: "2px solid #1e293b", paddingTop: 24, fontSize: 28 }}>
          <span style={{ color: "#94a3b8" }}>What does yours add up to?</span>
          <span style={{ background: "#5eead4", color: "#0b1120", borderRadius: 12, padding: "10px 22px", fontWeight: 700 }}>npx xray-my-agent</span>
        </div>
      </div>
    ),
    { ...size, ...((loaded) => (loaded ? { fonts: loaded } : {}))(await fonts()) },
  );
}
