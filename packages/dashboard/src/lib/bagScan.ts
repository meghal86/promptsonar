import type { XrayNumbers } from "@promptsonar/core";

/**
 * The picture on a shared card: the agent's bag on an airport scanner. Drawn
 * from the counts in the link, so two cards look alike only when the numbers
 * are. Scanner colours: orange is paper, blue is metal, green is electronics.
 */
export const INK = "#17233f";
export const PAPER = "#e98a2c";
export const METAL = "#2458a8";
export const CIRCUIT = "#4d9a55";
export const FILM = "#f8fafb";

const WAR_AND_PEACE = 587_287;
const FLOOR = 432;
const SHELF = { left: 598, right: 846 };

/** Small repeatable irregularities, seeded by the card's own numbers. */
function wobble(seed: number): () => number {
  let state = (seed % 2_147_483_646) + 1;
  return () => (state = (state * 48_271) % 2_147_483_647) / 2_147_483_647;
}

function book(x: number, width: number, height: number, tilt: number, shade: number): string {
  const top = FLOOR - height;
  const cover = Math.max(2, Math.min(5, width * 0.12));
  const pages: string[] = [];
  for (let at = cover + 3; at < width - cover - 1; at += 4) pages.push(`<path d="M${x + at} ${top + 7}V${FLOOR - 6}" stroke-width=".8" opacity=".35"/>`);
  return `<g transform="rotate(${tilt} ${x + width} ${FLOOR})" stroke="#a34f0c">
    <rect x="${x}" y="${top}" width="${width}" height="${height}" rx="2" fill="${PAPER}" fill-opacity="${shade}" stroke-width="1"/>
    <rect x="${x}" y="${top}" width="${cover}" height="${height}" fill="#c2630f" fill-opacity=".55" stroke="none"/>
    <rect x="${x + width - cover}" y="${top}" width="${cover}" height="${height}" fill="#c2630f" fill-opacity=".55" stroke="none"/>
    ${pages.join("")}
  </g>`;
}

function books(card: XrayNumbers): string {
  if (card.words === 0) return "";
  const next = wobble(card.words);
  const room = SHELF.right - SHELF.left;
  const volumes = Math.max(1, Math.min(16, Math.floor(card.words / WAR_AND_PEACE)));
  // Under one War and Peace: a single book, as thick as its share of one.
  const width = volumes === 1 ? Math.max(12, Math.min(74, (card.words / WAR_AND_PEACE) * 74)) : Math.min(46, room / volumes - 1.5);
  // A few books start further in, so the last one can lean without leaving the bag.
  let x = volumes === 1 ? SHELF.left + 96 : SHELF.left;
  const out: string[] = [];
  for (let index = 0; index < volumes; index++) {
    const last = index === volumes - 1 && x + width < SHELF.right - 40;
    out.push(book(x, width, 196 + next() * 46, last ? -9 : 0, 0.42 + next() * 0.2));
    x += width + 1.5;
    if (index === volumes - 2 && x + width < SHELF.right - 40) x += 30;
  }
  return out.join("");
}

// An adjustable spanner, leaning on the wall of the bag.
const SPANNER = `<g transform="translate(893 300) rotate(12)" stroke="#163a75" stroke-width="1.4" fill="${METAL}">
  <path fill-opacity=".74" fill-rule="evenodd" d="M-11 -52 L-11 112 Q-11 126 0 126 Q11 126 11 112 L11 -52 Q30 -62 30 -86 Q30 -104 17 -114 L17 -84 L-7 -78 L-13 -112 Q-32 -100 -30 -78 Q-28 -58 -11 -52Z M0 104 a6 6 0 1 0 .1 0Z"/>
  <path fill-opacity=".35" d="M-5 -36 H5 V84 H-5Z"/>
  <rect x="-9" y="-70" width="18" height="11" rx="2" fill="#0f2c5c" fill-opacity=".8"/>
  <path d="M-5 -70v11M-1 -70v11M3 -70v11" stroke="#fff" stroke-opacity=".5" stroke-width="1"/>
</g>`;

// A phone: green board, blue battery, camera, coil.
const PHONE = `<g transform="translate(944 226) rotate(-4)" stroke="#2c6b38" stroke-width="1.3">
  <rect width="92" height="184" rx="14" fill="${CIRCUIT}" fill-opacity=".3" stroke-width="2.4"/>
  <rect x="7" y="7" width="78" height="170" rx="8" fill="none" opacity=".6"/>
  <rect x="35" y="66" width="44" height="98" rx="4" fill="${METAL}" fill-opacity=".45" stroke="#163a75"/>
  <path d="M13 60V160H29V120H25V60Z" fill="${CIRCUIT}" fill-opacity=".6"/>
  <rect x="15" y="72" width="8" height="8" fill="#1d4a27" fill-opacity=".8"/><rect x="15" y="88" width="8" height="14" fill="#1d4a27" fill-opacity=".7"/><rect x="16" y="130" width="10" height="10" fill="#1d4a27" fill-opacity=".8"/>
  <rect x="12" y="13" width="34" height="34" rx="9" fill="${CIRCUIT}" fill-opacity=".5"/>
  <circle cx="22" cy="23" r="6" fill="${METAL}" fill-opacity=".7"/><circle cx="36" cy="37" r="6" fill="${METAL}" fill-opacity=".7"/>
  <g fill="none" stroke="#163a75" opacity=".55"><circle cx="57" cy="115" r="17"/><circle cx="57" cy="115" r="13"/><circle cx="57" cy="115" r="9"/></g>
  <path d="M36 172h20" stroke-width="4" opacity=".7"/>
</g>`;

const KEY = (angle: number, teeth: string) => `<g transform="rotate(${angle})">
  <path fill-rule="evenodd" d="M0 46 a20 20 0 1 1 .1 0Z M0 24 a6.5 6.5 0 1 0 -.1 0Z"/>
  <path d="M-5 45 H5 V${teeth} L0 118 L-5 112Z"/>
</g>`;

const KEYS = `<g transform="translate(1094 262)" fill="${METAL}" fill-opacity=".72" stroke="#163a75" stroke-width="1.3">
  ${KEY(16, "62h6v7h-6v6h9v8h-9v6h5v7h-5V112")}
  ${KEY(-13, "58h8v6h-8v9h5v6h-5v8h9v7h-9V112")}
  <g fill="none" stroke-width="3.6" stroke-opacity=".85"><circle cx="1" cy="-8" r="25"/></g>
</g>`;

const BAG = `<g fill="none" stroke="#5f7da6">
  <g stroke="${METAL}" stroke-opacity=".6"><path d="M786 108V54Q786 42 798 42H938Q950 42 950 54V108" stroke-width="5.5"/><path d="M786 112V420M950 112V420" stroke-width="4" stroke-opacity=".22"/></g>
  <rect x="574" y="108" width="582" height="344" rx="40" fill="#9db4d1" fill-opacity=".13" stroke-width="5" stroke-opacity=".6"/>
  <rect x="585" y="119" width="560" height="322" rx="31" stroke-width="1.4" stroke-opacity=".6"/>
  <path d="M580 176H1150" stroke-width="4" stroke-dasharray="2.5 3" stroke-opacity=".5"/>
  <path d="M640 109V452M1090 109V452" stroke-width="9" stroke-opacity=".11"/>
  <g stroke="${METAL}" stroke-opacity=".7"><g fill="${METAL}" fill-opacity=".25"><circle cx="700" cy="463" r="12" stroke-width="3"/><circle cx="1030" cy="463" r="12" stroke-width="3"/></g><circle cx="700" cy="463" r="4" stroke-width="2"/><circle cx="1030" cy="463" r="4" stroke-width="2"/></g>
  <rect x="1040" y="169" width="17" height="14" rx="3" fill="${METAL}" fill-opacity=".7" stroke="none"/>
</g>`;

/** Where each number's pointer starts, on the object it counts. */
export const POINTERS = { canRun: 872, online: 972, keys: 1064 };

export function bagScan(card: XrayNumbers): string {
  const lines = [card.canRun > 0 && [POINTERS.canRun, 418], card.online > 0 && [POINTERS.online, 402], card.keys > 0 && [POINTERS.keys, 366]]
    .filter((line): line is [number, number] => Boolean(line))
    .map(([x, y]) => `<path d="M${x} ${y}V492" stroke="${INK}" stroke-width="1.6"/><circle cx="${x}" cy="${y}" r="4" fill="${INK}"/>`);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
    ${BAG}
    <g style="mix-blend-mode:multiply">${books(card)}</g>
    ${card.canRun > 0 ? `<g style="mix-blend-mode:multiply">${SPANNER}</g>` : ""}
    ${card.online > 0 ? `<g style="mix-blend-mode:multiply">${PHONE}</g>` : ""}
    ${card.keys > 0 ? `<g style="mix-blend-mode:multiply">${KEYS}</g>` : ""}
    ${lines.join("")}
  </svg>`;
}
