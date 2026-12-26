import { describe, expect, it } from "vitest";
import { bagScan } from "../src/lib/bagScan";

const card = (over = {}) => ({ skills: 50, canRun: 25, online: 5, keys: 10, words: 177_181, codeLines: 1, mcpServers: 0, ...over });
const count = (svg: string, part: string) => svg.split(part).length - 1;
const books = (words: number) => count(bagScan(card({ words })), 'stroke="#a34f0c"');

describe("the bag on a shared card", () => {
  it("packs one book per War and Peace, within the room there is", () => {
    expect(books(0)).toBe(0);
    expect(books(2_300)).toBe(1);
    expect(books(177_181)).toBe(1);
    expect(books(7_882_796)).toBe(13);
    expect(books(999_999_999)).toBe(16);
  });
  it("shows an object, with its pointer, only when its number is above zero", () => {
    expect(count(bagScan(card()), "V492")).toBe(3);
    expect(count(bagScan(card({ online: 0, keys: 0 })), "V492")).toBe(1);
    expect(count(bagScan(card({ canRun: 0, online: 0, keys: 0, words: 0 })), "multiply\"></g>")).toBe(1);
  });
  it("draws the same card the same way every time", () => {
    expect(bagScan(card())).toBe(bagScan(card()));
    expect(bagScan(card({ words: 999_999_999 }))).not.toMatch(/NaN|undefined/);
  });
});
