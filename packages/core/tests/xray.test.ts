import { describe, expect, it } from 'vitest';
import { bookComparison, decodeXray, encodeXray, readingTime, xrayHeadline, xrayType, type XrayNumbers } from '../src/xray';

const card = (over: Partial<XrayNumbers> = {}): XrayNumbers => ({ skills: 50, canRun: 25, online: 6, keys: 10, words: 229_751, codeLines: 79_291, mcpServers: 2, ...over });

describe('agent X-ray card', () => {
    it('the link round-trips the counts and nothing else', () => {
        expect(encodeXray(card())).toBe('1-50-25-6-10-229751-79291-2');
        expect(decodeXray(encodeXray(card()))).toEqual(card());
    });

    it('rejects malformed, impossible or oversized codes', () => {
        for (const bad of ['', '1', '1-2-3', '2-1-1-1-1-1-1-1', '1-5-9-0-0-1-1-1', '1-1-1-1-1-1-1-x', '1-1-1-1-1-1-1-1-1', '1-1-1-1-1-9999999999-1-1', '1-<b>-1-1-1-1-1-1']) {
            expect(decodeXray(bad), bad).toBeUndefined();
        }
        expect(encodeXray(card({ words: -5, codeLines: Number.NaN }))).toBe('1-50-25-6-10-0-0-2');
    });

    it('compares with the longest book it beats, and stays quiet when short', () => {
        expect(bookComparison(300)).toBeUndefined();
        expect(bookComparison(50_000)).toBe('longer than The Great Gatsby');
        expect(bookComparison(229_751)).toBe('longer than Moby-Dick');
        expect(bookComparison(1_300_000)).toBe('2 times as long as War and Peace');
        expect(xrayHeadline(card())).toBe("My AI agent has 229,751 words of instructions installed. That's longer than Moby-Dick.");
        expect(xrayHeadline(card({ words: 300 }))).toBe('My AI agent has 300 words of instructions installed.');
    });

    it('reading time and types', () => {
        expect(readingTime(238)).toBe('about 1 minute');
        expect(readingTime(229_751)).toBe('about 16 hours');
        expect(readingTime(7_000_000)).toBe('about 12 working weeks');
        expect(xrayType(card()).name).toBe('The Skeleton Key');
        expect(xrayType(card({ online: 0 })).name).toBe('The Power Tool');
        expect(xrayType(card({ canRun: 5 })).name).toBe('The Bookworm');
        expect(xrayType(card({ skills: 0, canRun: 0, online: 0, keys: 0 })).name).toBe('The Blank Slate');
        expect(xrayType(card({ skills: 2, canRun: 1, online: 0, keys: 0 })).name).toBe('The Minimalist');
    });
});
