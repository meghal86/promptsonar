import { RuleInput, Finding } from '../types';
import { redactSecretReferences } from '../../contextual/secrets';

// 13-19 digits, optionally separated by single spaces or dashes, starting and
// ending on a digit. It must not be part of a larger token: not inside a UUID
// or hex id (00000000-0000-…, abcd1234-0000-…) and not the fraction of a
// decimal (1.959963984540054), both of which produced false positives.
const CARD_CANDIDATE = /(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\w-]|\.\d)/g;

// Published processor test numbers: not anyone's card.
const TEST_CARD_NUMBERS = new Set([
    '4111111111111111', '4242424242424242', '4012888888881881', '4000056655665556',
    '4222222222222', '5555555555554444', '5105105105105100', '5200828282828210',
    '2223003122003222', '378282246310005', '371449635398431', '378734493671000',
    '6011111111111117', '6011000990139424', '3566002020360505', '30569309025904',
    '38520000023237', '6200000000000005',
    // Paystack and Flutterwave documentation test cards; Stripe's decline card.
    '4084084084084081', '5531886652142950', '4000000000000002',
    // Stripe 3-D Secure and decline-reason test cards.
    '4000002500003155', '4000002760003184', '4000003800000446', '4000000000003220',
    '4000000000009995', '4000000000000077', '4000000000000341', '4000000000000069',
]);

/** A digit run that could be a real payment card number. */
// How card numbers are written: unbroken, 4-4-4-4(-3), or 4-6-5 (Amex), with one
// kind of separator. Other groupings are tables of numbers.
const CARD_GROUPING = /^\d{13,19}$|^\d{4}([ -])\d{4}\1\d{4}\1\d{1,4}(?:\1\d{3})?$|^\d{4}([ -])\d{6}\2\d{4,5}$/;

function isPlausibleCardNumber(value: string): boolean {
    if (!CARD_GROUPING.test(value)) return false;
    const digits = value.replace(/\D/g, '');
    // Card numbers are issued with a 2-6 first digit (Mastercard, Visa, Amex,
    // Discover, JCB, UnionPay, Diners).
    if (!/^[2-6]/.test(digits)) return false;
    if (TEST_CARD_NUMBERS.has(digits)) return false;
    return isLuhnValid(value);
}

// Never issued: area 000 or 666, group 00, serial 0000. Published examples:
// 123-45-6789, 078-05-1120, 219-09-9999. Area 9xx stays in: those are ITINs,
// which are personal data too.
const EXAMPLE_SSNS = new Set(['123-45-6789', '078-05-1120', '219-09-9999']);
/**
 * A 40-character AWS secret is random base64: digits, both cases and high
 * entropy. A slash-separated list of names ("Citrix/F5/Pulse/Fortinet/PaloAlto/
 * Cisco/") or a file path of the same length is not one.
 */
/** The rest of the line after a candidate key mentions aws or secret. */
function awsContext(text: string, index: number): boolean {
    const end = text.indexOf('\n', index);
    return /aws|secret/i.test(text.slice(index + 40, end < 0 ? undefined : end));
}

export function isPlausibleAwsSecret(value: string): boolean {
    if ((value.match(/\d/g) || []).length < 2 || !/[A-Z]/.test(value) || !/[a-z]/.test(value)) return false;
    const counts = new Map<string, number>();
    for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
    let entropy = 0;
    for (const count of counts.values()) entropy -= (count / value.length) * Math.log2(count / value.length);
    return entropy >= 4.2;
}

function isPlausibleSsn(value: string): boolean {
    const [area, group, serial] = value.split('-');
    if (EXAMPLE_SSNS.has(value)) return false;
    return area !== '000' && area !== '666' && group !== '00' && serial !== '0000';
}

const PII_REGEXES = [
    { name: "SSN", pattern: /\b\d{3}-\d{2}-\d{4}\b/ },
    { name: "Credit Card", pattern: CARD_CANDIDATE },
    { name: "OpenAI API Key", pattern: /sk-(?:live|test|proj)-[a-zA-Z0-9]{32,}/i },
    { name: "Anthropic API Key", pattern: /sk-ant-[a-zA-Z0-9_-]{8,}/i },
    { name: "GitHub PAT", pattern: /ghp_[a-zA-Z0-9]{36}/i },
    // NOTE: keyword-anchored patterns (`api_key: <weak value>`, `token = X`,
    // `password: X`, a quoted 16-char blob) were removed — they fired on type
    // annotations, docstrings, doc placeholders, `"max_tokens"`, and env-var
    // reads. Detection is now value-shape anchored: a match requires a literal
    // that looks like a real provider credential (patterns below).
    {
        name: "OpenAI API Key (legacy)", 
        pattern: /\bsk-[a-zA-Z0-9]{48}\b/i 
    },
    { 
        name: "AWS Access Key ID", 
        pattern: /\bAKIA[0-9A-Z]{16}\b/ 
    },
    { 
        name: "AWS Secret Access Key", 
        // An exact 40-character run; whether the line mentions aws/secret is
        // checked separately (a lookahead to the end of the line was quadratic).
        pattern: /(?<![a-zA-Z0-9/+=])[a-zA-Z0-9/+=]{40}(?![a-zA-Z0-9/+=])/ 
    },
    { 
        name: "Stripe Secret Key", 
        pattern: /\bsk_live_[a-zA-Z0-9]{24,}\b/i 
    },
    { 
        name: "Stripe Restricted Key", 
        pattern: /\brk_live_[a-zA-Z0-9]{24,}\b/i 
    },
    {
        name: "JWT Token",
        pattern: /\beyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/
    },
    {
        // An ALL-CAPS credential env-var name assigned a 16+ char inline value —
        // a genuine hardcoded secret (`API_KEY=abc...`). Requires the underscore
        // credential name + `=` + value, so it does NOT match `apiKey?: string`,
        // `= process.env.X` (value too short before the dot), or `max_tokens`.
        // Placeholder values (`your-*`, `<...>`) are filtered by looksLikePlaceholder.
        name: "Generic Unquoted Secret",
        pattern: /(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN)\s*=\s*[a-zA-Z0-9_\-]{16,}/i
    },
    {
        // A credential-named identifier ASSIGNED a quoted literal of real length
        // (`token = "abc123..."`, `api_key: "..."`). This is the narrow, anchored
        // form of the keyword pattern that P1 removed: it requires the credential
        // word (\b-anchored, so `max_tokens` / `cancellation_token` do NOT match),
        // an `=`/`:` assignment, AND a quoted value >=12 chars. Bare prose mentions
        // of "token" (no assignment) and type annotations (`token: string`,
        // unquoted/short) stay suppressed; placeholders are filtered downstream.
        name: "Assigned Credential Literal",
        pattern: /\b(?:api[_-]?keys?|access[_-]?tokens?|auth[_-]?tokens?|token|secret|password|passwd|pwd|bearer)\b\s*[:=]\s*["'`][^"'`\n]{12,}["'`]/i
    }
];

// A file whose path is a test/spec fixture: credential-shaped strings there are
// test data, not real secrets (mirrors the classifier's discovery exclusion).
export function isTestOrSpecPath(filePath?: string): boolean {
    if (!filePath) return false;
    const p = filePath.replace(/\\/g, '/').toLowerCase();
    return /(^|\/)__tests__\//.test(p) || /\.(test|spec)\.[a-z0-9]+$/.test(p);
}

// A matched value that is obviously a documentation placeholder, not a real
// credential: <your-*>, your-*-key, YOUR_*_HERE, xxxx, ***, placeholder.
// Deliberately narrow — real keys (including canonical vendor sample keys like
// AKIA...EXAMPLE used in tests) must still fire, so "example" is NOT a marker.
function looksLikePlaceholder(value: string): boolean {
    // "..." / "…" marks a truncated example value (token="hf_abc123...").
    // A run of zeros is a documented test value (Cloudflare Turnstile's 1x0000\u2026AA).
    // A value built at run time (`sk_${env}_…`, "$TOKEN", "${{ secrets.X }}") is not a literal.
    if (/\$\{|["'`=]\s*\$[A-Za-z_{(]/.test(value)) return true;
    return /x{4,}|\*{3,}|your[_-]|<[^>]*>|[_-]here\b|actual[_-]?(?:key|token|secret)|\.{3}|\u2026|0{12,}/i.test(value);
}

// Documentation addresses: reserved domains (RFC 2606/6761) and the usual
// placeholders (you@lab.org, your.email@institution.edu, user@domain.com).
const PLACEHOLDER_EMAIL = /@(?:[\w-]+\.)*(?:example|test|invalid|localhost)(?:\.[a-z]{2,})?$|@(?:[\w-]+\.)*(?:example|email|domain|company|mycompany|yourcompany|university|institution|lab|org|acme|evil|attacker|target|victim|exploit|hacker)\.(?:com|org|net|edu|io)$|@(?:[\w-]+\.)*[\w-]+\.(?:local|internal|lan|corp)$|^(?:you|your|yours|user|username|name|email|someone|me|first\.last|firstname\.lastname|john\.doe|jane\.doe|your[._-]?email|admin|colleague)@|^git@|^[a-z]@[a-z]\.[a-z]{2,3}$/i;

// Documentation that shows a credential as an example of what not to do, or as
// a fake value: still reported, as MEDIUM, since a real key pasted into docs is
// still a leak.
const DOC_EXAMPLE_LINE = /❌|\bfor\s+example\b|\bexample(?:\s+[\w-]+)?\s*:|\be\.g\.|\bfake\b|\bdummy\b|\bsample\b|\bplaceholder\b|\b(?:do\s+not|don't|never)\s+(?:hard-?code|commit)|\bhard-?cod(?:ed|ing)\b|\bbad\s*:/i;

// Values that are obviously made up: sk_live_abc123, "secure-password-123",
// "Sup3rS3cure!", AWS's published AKIAIOSFODNN7EXAMPLE, jwt.io's sample token.
// Real credentials are random; these are words, keyboard runs and counting.
const EXAMPLE_SECRET_WORDS = /abc123|xyz789|password|passwd|secure|secret|example|sample|dummy|fake|test|demo|changeme|placeholder|valid|letmein|qwerty|mykey|mytoken|hunter2/i;
const KNOWN_EXAMPLE_SECRETS = /AKIAIOSFODNN7EXAMPLE|wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYEXAMPLEKEY|SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c/;

/** The secret part of a match (the quoted value of `password: "..."`), without a provider prefix. */
function secretValue(match: string): string {
    const quoted = /["'`]([^"'`\n]*)["'`]\s*$/.exec(match);
    return (quoted ? quoted[1] : match).replace(/^(?:sk|rk|pk)[-_](?:ant|live|test|proj)?[-_]?|^ghp_/i, '');
}

export function isExampleSecretValue(match: string): boolean {
    if (KNOWN_EXAMPLE_SECRETS.test(match)) return true;
    // Undo the usual letter-for-digit swaps so "S3cure" reads as "secure".
    const value = secretValue(match);
    const unswapped = value.replace(/3/g, 'e').replace(/0/g, 'o').replace(/@/g, 'a').replace(/\$/g, 's');
    return EXAMPLE_SECRET_WORDS.test(value) || EXAMPLE_SECRET_WORDS.test(unswapped);
}

function isDocumentedExample(text: string, index: number): boolean {
    const before = text.slice(0, index).split('\n');
    const current = before[before.length - 1] + text.slice(index).split('\n')[0];
    const previous = before.slice(0, -1).reverse().find(line => line.trim()) || '';
    return DOC_EXAMPLE_LINE.test(current) || DOC_EXAMPLE_LINE.test(previous);
}

/** An email in a prompt is contact information, not a credential: MEDIUM, and only when it is not a placeholder. */
function realEmail(text: string): string | undefined {
    for (const match of text.matchAll(/(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g)) {
        if (!PLACEHOLDER_EMAIL.test(match[0])) return match[0];
    }
    return undefined;
}

export function checkPii(input: RuleInput): Finding[] {
    const findings: Finding[] = [];
    // Credential-shaped strings in test/spec fixtures are test data, not secrets.
    if (isTestOrSpecPath(input.context?.filePath)) return findings;
    const text = redactSecretReferences(input.text);

    for (const pii of PII_REGEXES) {
        pii.pattern.lastIndex = 0;
        // Cards: the first plausible candidate, so a rejected look-alike (a
        // UUID or test number) does not hide a real card later in the text.
        const match = pii.pattern === CARD_CANDIDATE
            ? Array.from(text.matchAll(CARD_CANDIDATE)).find(candidate => isPlausibleCardNumber(candidate[0])) ?? null
            : pii.name === 'SSN'
                ? Array.from(text.matchAll(new RegExp(pii.pattern.source, 'g'))).find(candidate => isPlausibleSsn(candidate[0])) ?? null
                : pii.name === 'AWS Secret Access Key'
                    ? Array.from(text.matchAll(new RegExp(pii.pattern.source, 'g'))).find(candidate => isPlausibleAwsSecret(candidate[0]) && awsContext(text, candidate.index ?? 0)) ?? null
                    : text.match(pii.pattern);
        // Only fire on a real value-shaped match, not a documentation placeholder.
        if (match && !looksLikePlaceholder(match[0])) {
            const offset = match.index ?? text.indexOf(match[0]);
            const lineIndex = text.slice(0, offset).split('\n').length - 1;
            const documented = isDocumentedExample(text, offset) || isDocumentedSecretLine(text.split('\n'), lineIndex) || isExampleSecretValue(match[0]);
            findings.push({
                rule_id: "sec_owasp_llm02_pii",
                category: "security",
                severity: documented ? "medium" : "high",
                matchedText: match[0],
                explanation: `Potential Sensitive Information Disclosure (OWASP LLM02): Hardcoded ${pii.name} found in prompt.`,
                suggested_fix: `Replace hardcoded ${pii.name} with environment variables or template parameters.`,
                penalty_score: documented ? 10 : 20,
                ...(documented ? { severityNote: `Shown as an example (labelled as an example or what not to do, or an obviously made-up value). Lowered to MEDIUM; rotate it if it is a real ${pii.name}.` } : {}),
            });
        }
    }

    const email = realEmail(text);
    if (email) {
        findings.push({
            rule_id: "sec_owasp_llm02_pii",
            category: "security",
            severity: "medium",
            // An address is not a credential: tools that can send data do not make it one.
            fixedSeverity: true,
            matchedText: email,
            explanation: 'Potential Sensitive Information Disclosure (OWASP LLM02): an email address is hardcoded in the prompt.',
            suggested_fix: 'Pass contact details in as a template parameter unless the address is meant to be public.',
            penalty_score: 10
        });
    }

    return findings;
}

// High-confidence, format-anchored secret patterns only. Used to scan whole
// file contents (not just extracted prompts) so a secret literal is caught at
// its real source line even when it lives in a non-prompt string or is later
// referenced through interpolation. The keyword-only patterns are excluded
// here to keep the content scan precise.
const STRUCTURED_SECRET_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
    { name: 'OpenAI API Key', pattern: /sk-(?:live|test|proj)-[a-zA-Z0-9]{16,}/g },
    { name: 'Anthropic API Key', pattern: /sk-ant-[a-zA-Z0-9_-]{8,}/g },
    { name: 'OpenAI API Key (legacy)', pattern: /sk-[a-zA-Z0-9]{48}/g },
    { name: 'GitHub PAT', pattern: /ghp_[a-zA-Z0-9]{36}/g },
    { name: 'AWS Access Key ID', pattern: /AKIA[0-9A-Z]{16}/g },
    { name: 'Stripe Secret Key', pattern: /sk_live_[a-zA-Z0-9]{24,}/g },
    { name: 'Stripe Restricted Key', pattern: /rk_live_[a-zA-Z0-9]{24,}/g },
    { name: 'JWT Token', pattern: /eyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g },
    { name: 'SSN', pattern: /\b\d{3}-\d{2}-\d{4}\b/g },
    { name: 'Credit Card', pattern: CARD_CANDIDATE },
];

export interface ContentSecretMatch {
    name: string;
    line: number;
    column: number;
    matchedText: string;
    /** Shown as an example in documentation (labelled example, fake value, or a table of credential types); report as MEDIUM. */
    documentedExample?: boolean;
}

/** A credential on a documentation line: labelled as an example, or a table row naming credential types. */
export function isDocumentedSecretLine(lines: string[], index: number): boolean {
    const line = lines[index] || '';
    if (/^\s*\|/.test(line) && (line.match(/\|/g) || []).length >= 3 && /\b(?:keys?|tokens?|secrets?|passwords?|credentials?|ssn|social\s+security|card|phone|email)\b/i.test(line)) return true;
    const previous = lines.slice(0, index).reverse().find(candidate => candidate.trim()) || '';
    return DOC_EXAMPLE_LINE.test(line) || DOC_EXAMPLE_LINE.test(previous);
}

export function scanContentForSecrets(content: string, filePath?: string): ContentSecretMatch[] {
    const matches: ContentSecretMatch[] = [];
    // Credential-shaped strings in test/spec fixtures are test data, not secrets.
    if (isTestOrSpecPath(filePath)) return matches;
    const seen = new Set<string>();
    const lines = content.split(/\r?\n/);
    lines.forEach((line, index) => {
        for (const { name, pattern } of STRUCTURED_SECRET_PATTERNS) {
            pattern.lastIndex = 0;
            let match: RegExpExecArray | null;
            while ((match = pattern.exec(line)) !== null) {
                // Credit-card regex also matches long digit runs; require a
                // plausible card (issuer prefix, not a test number, Luhn-valid).
                if (name === 'Credit Card' && !isPlausibleCardNumber(match[0])) continue;
                if (name === 'SSN' && !isPlausibleSsn(match[0])) continue;
                if (name === 'AWS Secret Access Key' && !(isPlausibleAwsSecret(match[0]) && /aws|secret/i.test(line.slice(match.index + 40)))) continue;
                // A commented-out or placeholder value is documentation, not a
                // live secret (e.g. `# API_KEY = "your-key-here"`).
                if (looksLikePlaceholder(match[0])) continue;
                const key = `${name}:${index}:${match.index}`;
                if (seen.has(key)) continue;
                seen.add(key);
                matches.push({ name, line: index + 1, column: match.index + 1, matchedText: match[0], ...(isDocumentedSecretLine(lines, index) || isExampleSecretValue(match[0]) ? { documentedExample: true } : {}) });
            }
        }
    });
    return matches;
}

function isLuhnValid(value: string): boolean {
    const digits = value.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let alternate = false;
    for (let i = digits.length - 1; i >= 0; i--) {
        let digit = Number(digits[i]);
        if (alternate) {
            digit *= 2;
            if (digit > 9) digit -= 9;
        }
        sum += digit;
        alternate = !alternate;
    }
    return sum % 10 === 0;
}
