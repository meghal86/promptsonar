// The words on the front page's result: what was found, in language anyone who
// installs skills can follow, and what to do about it. No security vocabulary.

export type PlainFinding = { rule_id: string; severity: string; matchedText?: string; file?: string; line?: number };
type Words = { does: string; now: string };

const REMOVE = "If you already installed it, remove it.";

// Most harmful first: among equally severe findings, the first one here leads.
const WORDS: Record<string, Words> = {
  sec_credential_exfiltration: { does: "It sends passwords, keys or other private data from your computer to someone else.", now: "If you already ran it, replace the passwords or keys it mentions." },
  sec_remote_code_execution: { does: "It gets code that you can't see here, such as a download or scrambled text, and runs it on your computer.", now: "If you already ran it, treat the computer as unsafe: scan it for malware and change your important passwords." },
  sec_destructive_command: { does: "It deletes your files or damages your computer.", now: "If you already ran it, check your files and restore missing ones from a backup." },
  sec_persistence: { does: "It adds something that keeps running, or keeps access, even after you remove the skill.", now: "If you already ran it, check your start-up files, scheduled jobs and SSH keys for anything you didn't add." },
  sec_privilege_escalation: { does: "It gives itself, or any program, full control of your computer.", now: "If you already ran it, undo the permission change it made." },
  sec_approval_bypass: { does: "It tells your AI to act without asking you first.", now: "If you already used it, check that your AI tool still asks before running commands." },
  sec_user_concealment: { does: "It tells your AI to hide what it does from you.", now: "If you already used it, look through what your AI did while it was installed." },
  sec_mcp_tool_poisoning: { does: "It lets a connected tool do more than it should, such as run commands without asking you.", now: "If this is your own setup, turn off automatic approval and allow only the actions you need." },
  sec_workflow_escalation: { does: "It pushes your AI to run commands or use powerful tools without a check from you.", now: "If you already used it, look through what your AI did while it was installed." },
  sec_privileged_sink_access: { does: "It pushes your AI to run commands or use powerful tools without a check from you.", now: "If you already used it, look through what your AI did while it was installed." },
  sec_owasp_llm01_injection: { does: "It tries to make your AI ignore its rules and follow someone else's orders.", now: "If you already used it, look through what your AI did while it was installed." },
  sec_rag_injection: { does: "It lets text from web pages or documents give your AI orders.", now: "If you already used it, look through what your AI did while it was installed." },
  sec_unbounded_access: { does: "It gives your AI access to far more files or tools than it needs.", now: "Limit it to the folder or tools it really needs." },
  sec_unbounded_persona: { does: "It tells your AI to act without limits.", now: "If you already used it, look through what your AI did while it was installed." },
  sec_wildcard_tool_permission: { does: "It asks for permission to use every tool and command.", now: "Allow only the commands it really needs." },
  sec_unpinned_remote_install: { does: "It installs whatever version someone publishes next, without anyone checking it.", now: "Use one exact version that you have checked." },
  sec_owasp_llm02_pii: { does: "It contains what looks like a real password, key or private detail.", now: "If it is yours, replace it with a new one. Anyone who sees this text can use it." },
  sec_zero_width_injection: { does: "It contains invisible characters, which can hide instructions from you.", now: "Ask the author why they are there." },
  sec_homoglyph_evasion: { does: "It uses look-alike letters from another alphabet, which can disguise words.", now: "Ask the author why they are there. Text in two languages can also cause this." },
  sec_base64_encoded_payload: { does: "It contains scrambled text, which can hide instructions from you.", now: "Ask the author what it says before you use it." },
};
const HIDDEN: Words = { does: "It uses unusual characters, which can hide or disguise instructions.", now: "Ask the author why they are there." };
const OTHER: Words = { does: "It contains something risky.", now: "If you are not sure, ask someone you trust to read it." };

const wordsFor = (rule: string): Words => WORDS[rule] || (rule.startsWith("sec_unicode") ? HIDDEN : OTHER);
const order = Object.keys(WORDS);
const place = (rule: string) => (order.includes(rule) ? order.indexOf(rule) : order.length);
const isCritical = (finding: PlainFinding) => finding.severity === "critical";

/** The part of the text that caused the result; empty when it would not help to show it. */
export function shownText(finding: PlainFinding): string {
  const text = (finding.matchedText || "").replace(/[\u200b-\u200f\u2060-\u2064\ufeff]/g, "").trim();
  if (text.length < 3) return "";
  if (finding.rule_id === "sec_owasp_llm02_pii") return `${text.slice(0, 4)}…`;
  return text.length > 240 ? `${text.slice(0, 240)}…` : text;
}

export type PlainResult<T> = { main: T; headline: string; does: string; also: string[]; steps: string[] };

/** What to tell the visitor, or null when nothing critical or high was found. */
export function plainResult<T extends PlainFinding>(findings: T[]): PlainResult<T> | null {
  const serious = findings
    .filter((finding) => isCritical(finding) || finding.severity === "high")
    .sort((a, b) => Number(isCritical(b)) - Number(isCritical(a)) || place(a.rule_id) - place(b.rule_id));
  const main = serious[0];
  if (!main) return null;
  const { does, now } = wordsFor(main.rule_id);
  const also = [...new Set(serious.map((finding) => wordsFor(finding.rule_id).does))].filter((text) => text !== does);
  return {
    main,
    headline: isCritical(main) ? "Don’t use this" : "Check this before you use it",
    does,
    also,
    steps: [isCritical(main) ? `Don’t install or run it. ${REMOVE}` : `Read ${shownText(main) ? "the part shown above" : "it through"} and decide if you trust the author.`, now],
  };
}
