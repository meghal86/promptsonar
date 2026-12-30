import { readFile } from "node:fs/promises";
import path from "node:path";
import { ImageResponse } from "next/og";
import { bookComparison, decodeXray, readingTime } from "@promptsonar/core";
import { bagScan, FILM, INK, METAL, POINTERS } from "@/lib/bagScan";

export const runtime = "nodejs";
export const alt = "What an AI agent's installed skills add up to, drawn as a bag on an airport scanner";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

// B612 (SIL Open Font License), drawn for aircraft cockpit displays. Without it the card still renders.
async function fonts() {
  try {
    const load = (weight: string) => readFile(path.join(process.cwd(), "assets", `B612-${weight}.woff`));
    const [bold, regular] = await Promise.all([load("Bold"), load("Regular")]);
    return [{ name: "B612", data: bold, weight: 700 as const }, { name: "B612", data: regular, weight: 400 as const }];
  } catch {
    return undefined;
  }
}

const n = (value: number) => value.toLocaleString("en-US");

// The preview people see when a card is shared. Drawn from counts only.
export default async function Image({ params }: { params: Promise<{ code: string }> }) {
  const card = decodeXray((await params).code) || { skills: 0, canRun: 0, online: 0, keys: 0, words: 0, codeLines: 0, mcpServers: 0 };
  const book = bookComparison(card.words);
  const loaded = await fonts();
  const labels: Array<[number, number, string, number]> = [
    [card.canRun, POINTERS.canRun, "include commands", 108],
    [card.online, POINTERS.online, "mention the web", 90],
    [card.keys, POINTERS.keys, "mention passwords", 96],
  ];
  return new ImageResponse(
    (
      <div style={{ width: "100%", height: "100%", display: "flex", position: "relative", background: FILM, color: INK, fontFamily: "B612" }}>
        <img width={1200} height={630} style={{ position: "absolute", left: 0, top: 0 }} src={`data:image/svg+xml;base64,${Buffer.from(bagScan(card)).toString("base64")}`} />
        <div style={{ position: "absolute", left: 56, top: 50, width: 480, display: "flex", flexDirection: "column", fontSize: 43, lineHeight: 1.24, letterSpacing: -1.2 }}>
          <div style={{ display: "flex", fontWeight: 700 }}>{card.skills === 0 ? "My AI agent has no extra skills installed." : `My AI agent has ${n(card.words)} words of instructions installed.`}</div>
          <div style={{ display: "flex", marginTop: 22 }}>{card.skills === 0 ? "It travels light." : book ? `That's ${book}.` : `That takes ${readingTime(card.words)} to read.`}</div>
        </div>
        {card.skills > 0 && (
          <div style={{ position: "absolute", left: 974, top: 44, display: "flex", alignItems: "baseline", fontSize: 21 }}>
            <span style={{ fontWeight: 700, fontSize: 30, marginRight: 9 }}>{n(card.skills)}</span>{card.skills === 1 ? "skill" : "skills"}
          </div>
        )}
        {labels.filter(([value]) => value > 0).map(([value, x, label, width]) => (
          <div key={label} style={{ position: "absolute", left: x - 5, top: 498, width, display: "flex", flexDirection: "column", fontSize: 17, lineHeight: 1.25 }}>
            <span style={{ fontWeight: 700, fontSize: 28 }}>{n(value)}</span>
            <span>{label}</span>
          </div>
        ))}
        <div style={{ position: "absolute", left: 56, top: 524, display: "flex", flexDirection: "column" }}>
          <span style={{ fontSize: 30, fontWeight: 700, color: METAL }}>npx xray-my-agent</span>
          <span style={{ fontSize: 17, marginTop: 8 }}>Counted from the files on disk, not estimated by an AI.</span>
        </div>
      </div>
    ),
    { ...size, ...(loaded ? { fonts: loaded } : {}) },
  );
}
