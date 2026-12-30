/**
 * The agent X-ray card: what the skills an AI agent has installed amount to.
 * Shared by the CLI (which measures) and the website (which draws a shared
 * card), so both always say the same thing about the same numbers.
 */
export interface XrayNumbers {
    skills: number;
    /** Skills that include commands or code, or ask for a shell. What the agent may run depends on its settings. */
    canRun: number;
    /** Skills whose text or code mentions web requests or web tools. */
    online: number;
    /** Skills that mention passwords, tokens or API keys. */
    keys: number;
    /** Words in each SKILL.md and the files it sends the agent to. */
    words: number;
    /** Non-blank lines of code shipped with the skills. */
    codeLines: number;
    mcpServers: number;
}

export const WORDS_PER_MINUTE = 238;
const FIELDS: Array<keyof XrayNumbers> = ['skills', 'canRun', 'online', 'keys', 'words', 'codeLines', 'mcpServers'];
const MAX: Record<keyof XrayNumbers, number> = { skills: 99_999, canRun: 99_999, online: 99_999, keys: 99_999, words: 999_999_999, codeLines: 999_999_999, mcpServers: 9_999 };

/** Commonly cited word counts; editions differ by a few percent. */
const BOOKS: Array<[number, string]> = [
    [4_543, 'the US Constitution'],
    [29_966, 'Animal Farm'],
    [47_094, 'The Great Gatsby'],
    [77_325, 'the first Harry Potter book'],
    [95_356, 'The Hobbit'],
    [206_052, 'Moby-Dick'],
    [587_287, 'War and Peace'],
];

/** "longer than Moby-Dick", "3 times as long as War and Peace", or undefined when it is short. */
export function bookComparison(words: number): string | undefined {
    const [longest, title] = BOOKS[BOOKS.length - 1];
    if (words >= longest * 2) return `${Math.floor(words / longest)} times as long as ${title}`;
    const book = [...BOOKS].reverse().find(([count]) => words > count);
    return book ? `longer than ${book[1]}` : undefined;
}

export function readingTime(words: number): string {
    const minutes = words / WORDS_PER_MINUTE;
    if (minutes < 1) return 'under a minute';
    if (minutes < 90) return `about ${Math.round(minutes)} minute${Math.round(minutes) === 1 ? '' : 's'}`;
    if (minutes < 200 * 60) return `about ${Math.round(minutes / 60)} hours`;
    return `about ${Math.round(minutes / 60 / 40)} working weeks`;
}

export interface XrayType { name: string; line: string }

/** A nickname for the setup, from its numbers alone. */
export function xrayType(n: XrayNumbers): XrayType {
    if (n.skills === 0) return { name: 'The Blank Slate', line: 'No skills installed. Nothing extra to trust yet.' };
    const runs = n.canRun / n.skills;
    if (n.skills >= 3 && runs >= 0.5 && n.online > 0 && n.keys > 0) return { name: 'The Skeleton Key', line: 'Commands, web access and passwords all come up in its skills.' };
    if (n.skills >= 3 && runs >= 0.5) return { name: 'The Power Tool', line: 'Most of its skills come with commands or code to run.' };
    if (n.skills < 5) return { name: 'The Minimalist', line: 'A short list of skills. Easy to keep an eye on.' };
    if (n.words >= 47_094) return { name: 'The Bookworm', line: 'More reading than doing.' };
    if (runs < 0.2) return { name: 'The Homebody', line: 'Mostly advice, very little to run.' };
    return { name: 'The All-Rounder', line: 'A bit of everything.' };
}

const clamp = (value: number, max: number) => Math.min(max, Math.max(0, Math.floor(Number.isFinite(value) ? value : 0)));

/** The numbers as a short code for a link. Only counts: no names, paths or findings. */
export function encodeXray(n: XrayNumbers): string {
    return ['1', ...FIELDS.map(field => String(clamp(n[field], MAX[field])))].join('-');
}

/** Reads a code from a link; undefined when it is not a well-formed, consistent card. */
export function decodeXray(code: string): XrayNumbers | undefined {
    if (!/^1(?:-\d{1,9}){7}$/.test(code)) return undefined;
    const values = code.split('-').slice(1).map(Number);
    const numbers = Object.fromEntries(FIELDS.map((field, index) => [field, clamp(values[index], MAX[field])])) as unknown as XrayNumbers;
    if (numbers.canRun > numbers.skills || numbers.online > numbers.skills || numbers.keys > numbers.skills) return undefined;
    return numbers;
}

/** The one sentence people share. */
export function xrayHeadline(n: XrayNumbers): string {
    if (n.skills === 0) return 'My AI agent has no extra skills installed.';
    const book = bookComparison(n.words);
    return `My AI agent has ${n.words.toLocaleString('en-US')} words of instructions installed${book ? `. That's ${book}` : ''}.`;
}
