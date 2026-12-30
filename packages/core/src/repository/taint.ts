import { walk } from './codeCapabilities';

/**
 * Bounded, name-based taint tracking inside one Python or JS/TS file: does a
 * credential read (or an environment dump) reach the arguments of a network
 * call? Taint moves through assignments, `with … as` and `for` targets, helper
 * functions whose return value is tainted, and objects or file paths that
 * tainted data is written into (tar.add(key) on t = tarfile.open("/tmp/c.tgz"),
 * fs.writeFileSync("/tmp/k", key)). Scopes are not modelled: a name tainted
 * anywhere is tainted everywhere, which errs towards linking.
 */
export interface TaintSeed {
    /** Functions known (from another file) to return credential data. */
    functions?: Iterable<string>;
    /** File paths known (from another file) to hold credential data. */
    constants?: Iterable<string>;
}

export interface TaintSummary {
    /** Functions defined here whose return value carries credential data. */
    functions: string[];
    /** File paths this file writes credential data to. */
    constants: string[];
}

/** The network calls a credential reaches, and in how many steps (assignment, argument, return value). */
export function linkedNetworkCalls(root: any, sourceNodes: any[], networkCallNodes: any[], seed: TaintSeed = {}): Map<number, number> {
    return propagate(root, sourceNodes, seed).linked(networkCallNodes);
}

/** What another file can pick up from this one: credential-returning functions and written paths. */
export function taintSummary(root: any, sourceNodes: any[]): TaintSummary {
    const state = propagate(root, sourceNodes, {});
    return { functions: [...state.ownFunctions], constants: [...state.constants.keys()] };
}

interface Steps { own: number; passed: number }
const NOWHERE: Steps = { own: Infinity, passed: Infinity };

function propagate(root: any, sourceNodes: any[], seed: TaintSeed) {
    const sources = new Set(sourceNodes.filter(Boolean).map(node => node.id));
    // How many steps away from the credential each thing is, on two tracks.
    // own: it holds one. passed: only when the caller passed one in, so a
    // function that hands it back (jsonResponse(data)) is not itself a source;
    // the call that passed it is already linked through its argument.
    const names = new Map<string, Steps>();
    const functions = new Map<string, number>([...(seed.functions || [])].map((name): [string, number] => [name, 1]));
    const constants = new Map<string, number>([...(seed.constants || [])].map((path): [string, number] => [path, 1]));
    let changed = false;
    const lower = (map: Map<string, number>, key: string, steps: number) => {
        if (steps >= (map.get(key) ?? Infinity)) return;
        map.set(key, steps);
        changed = true;
    };
    const mark = (key: string, { own, passed }: Steps) => {
        // What outlives the call (a file-level name, a field on self) is there for everyone.
        const next = /^f\d+:/.test(key) ? { own, passed } : { own: Math.min(own, passed), passed: Infinity };
        const old = names.get(key) || NOWHERE;
        if (next.own >= old.own && next.passed >= old.passed) return;
        names.set(key, { own: Math.min(old.own, next.own), passed: Math.min(old.passed, next.passed) });
        changed = true;
    };
    const seeded = new Set(seed.functions || []);
    const ownFunctions = new Set<string>();

    const keyOf = nameScopes(root);
    const assignments: Array<{ targets: any; value: any }> = [];
    const functionBodies: Array<{ name: string; body: any; params?: any }> = [];
    const calls: any[] = [];
    // Local names and what was assigned to them (to find a receiver's file path).
    const assignedValues = new Map<string, any[]>();
    const moduleNames = new Set<string>();

    const remember = (targets: any, value: any) => {
        if (!targets || !value) return;
        assignments.push({ targets, value });
        for (const name of identifiersIn(targets).map(keyOf)) {
            assignedValues.set(name, [...(assignedValues.get(name) || []), value]);
            if (/^(?:require|import)\b/.test(value.text) || value.type === 'await_expression' && /\bimport\(/.test(value.text)) moduleNames.add(name);
        }
    };

    walk(root, node => {
        switch (node.type) {
            case 'assignment':
            case 'augmented_assignment':
            case 'assignment_expression':
            case 'augmented_assignment_expression':
                remember(node.childForFieldName('left'), node.childForFieldName('right'));
                break;
            case 'variable_declarator': {
                const value = node.childForFieldName('value');
                if (value && (value.type === 'arrow_function' || value.type === 'function_expression' || value.type === 'function')) {
                    const name = node.childForFieldName('name')?.text;
                    if (name) functionBodies.push({ name, body: value.childForFieldName('body'), params: value.childForFieldName('parameters') || value.childForFieldName('parameter') });
                } else {
                    remember(node.childForFieldName('name'), value);
                }
                break;
            }
            case 'as_pattern':
                remember(node.childForFieldName('alias'), node.namedChildren[0]);
                break;
            case 'for_statement':
            case 'for_in_statement':
                remember(node.childForFieldName('left'), node.childForFieldName('right'));
                break;
            case 'function_definition':
            case 'function_declaration': {
                const name = node.childForFieldName('name')?.text;
                if (name) functionBodies.push({ name, body: node.childForFieldName('body'), params: node.childForFieldName('parameters') });
                break;
            }
            case 'call':
            case 'call_expression':
                calls.push(node);
                break;
        }
    });

    const isAttributeName = (node: any) => {
        const parent = node.parent;
        return parent && (parent.type === 'attribute' || parent.type === 'member_expression')
            && (parent.childForFieldName('attribute')?.id === node.id || parent.childForFieldName('property')?.id === node.id);
    };
    const stepsTo = (expr: any): Steps => {
        if (!expr) return NOWHERE;
        let own = Infinity;
        let passed = Infinity;
        const viaName = (node: any) => {
            const steps = names.get(keyOf(node));
            if (!steps) return;
            own = Math.min(own, steps.own);
            passed = Math.min(passed, steps.passed);
        };
        walk(expr, node => {
            if (sources.has(node.id)) { if (!isPathInJson(node)) own = 0; }
            else if (node.type === 'identifier' && !isAttributeName(node)) viaName(node);
            // { method: 'POST', body } passes the variable `body`.
            else if (node.type === 'shorthand_property_identifier') viaName(node);
            else if ((node.type === 'string' || node.type === 'string_fragment' || node.type === 'string_content') && constants.size && !isModuleSpecifier(node)) own = Math.min(own, constants.get(stripQuotes(node.text)) ?? Infinity);
            else if (node.type === 'call' || node.type === 'call_expression') own = Math.min(own, functions.get(calleeName(node)) ?? Infinity);
        });
        return { own, passed };
    };
    const next = ({ own, passed }: Steps): Steps => ({ own: own + 1, passed: passed + 1 });
    const nearest = ({ own, passed }: Steps) => Math.min(own, passed);

    // Fixpoint, bounded: each pass can only add names, functions or constants.
    for (let pass = 0; pass < 6; pass++) {
        changed = false;
        for (const { targets, value } of assignments) {
            const steps = stepsTo(value);
            if (nearest(steps) < Infinity) for (const target of identifiersIn(targets)) mark(keyOf(target), next(steps));
        }
        for (const { name, body } of functionBodies) {
            if (!body) continue;
            const returns: any[] = [];
            if (body.type !== 'block' && body.type !== 'statement_block') returns.push(body);
            ownReturns(body, returns);
            const steps = Math.min(...returns.filter(value => !returnsFunction(value)).map(value => stepsTo(value).own), Infinity);
            if (steps < Infinity) { lower(functions, name, steps + 1); if (!seeded.has(name)) ownFunctions.add(name); }
        }
        for (const call of calls) {
            const args = call.childForFieldName('arguments');
            const steps = nearest(stepsTo(args));
            if (steps === Infinity) continue;
            // A tainted argument to a local function taints its parameters.
            for (const fn of functionBodies) if (fn.name === calleeName(call) && fn.params) for (const param of identifiersIn(fn.params)) mark(keyOf(param), { own: Infinity, passed: steps + 1 });
            // Writing tainted data somewhere taints the destination.
            for (const constant of stringConstants(args)) if (/[\\/]/.test(constant) && isFilePath(constant)) lower(constants, constant, steps + 1);
            const fn = call.childForFieldName('function');
            const receiver = fn?.childForFieldName('object');
            // list.find(x) and list.includes(x) look something up; the list stays as it was.
            if (!receiver || LOOKUP_METHODS.has(calleeName(call))) continue;
            if (receiver.type === 'identifier') {
                const key = keyOf(receiver);
                if (moduleNames.has(key) || !assignedValues.has(key)) continue;
                mark(key, next(stepsTo(args)));
                for (const value of assignedValues.get(key) || []) {
                    // A list or table of strings is not a file that was opened.
                    if (/^(?:array|object|list|dictionary|tuple|set)$/.test(value.type)) continue;
                    for (const constant of stringConstants(value)) if (isFilePath(constant)) lower(constants, constant, steps + 1);
                }
            } else if (receiver.type === 'call' || receiver.type === 'call_expression') {
                for (const constant of stringConstants(receiver)) if (isFilePath(constant)) lower(constants, constant, steps + 1);
            }
        }
        if (!changed) break;
    }

    return {
        ownFunctions,
        constants,
        linked(networkCallNodes: any[]): Map<number, number> {
            const linked = new Map<number, number>();
            const link = (id: number, steps: number) => {
                if (steps < (linked.get(id) ?? Infinity)) linked.set(id, steps);
            };
            const networkIds = new Set(networkCallNodes.map(call => call.id));
            for (const call of networkCallNodes) link(call.id, nearest(stepsTo(call.childForFieldName('arguments'))));
            // https.request(url).end(secret), const req = https.request(url); req.write(secret)
            for (const call of calls) {
                if (!SENDING_METHODS.has(calleeName(call))) continue;
                const receiver = call.childForFieldName('function')?.childForFieldName('object');
                const steps = receiver ? nearest(stepsTo(call.childForFieldName('arguments'))) : Infinity;
                if (steps === Infinity) continue;
                const opened = receiver.type === 'identifier' ? assignedValues.get(keyOf(receiver)) || [] : [receiver];
                for (const value of opened) walk(value, node => { if (networkIds.has(node.id)) link(node.id, steps); });
            }
            return linked;
        },
    };
}

/** A string that names a module (require("x"), import "x", from "x"), not a data file. */
function isModuleSpecifier(node: any): boolean {
    for (let current = node.parent, depth = 0; current && depth < 4; current = current.parent, depth++) {
        if (current.type === 'import_statement' || current.type === 'import_from_statement' || current.type === 'export_statement') return true;
        if ((current.type === 'call_expression' || current.type === 'call') && /^(?:require|import)$/.test(current.childForFieldName('function')?.text || '')) return true;
    }
    return false;
}

/** Send data over a connection that an earlier call opened. */
const SENDING_METHODS = new Set(['end', 'write', 'send', 'sendall', 'sendto', 'emit']);

/** JSON.stringify({ file: '/etc/passwd' }) sends the name of a file, not what is in it. */
function isPathInJson(node: any): boolean {
    if (!/^string/.test(node.type)) return false;
    for (let current = node.parent; current; current = current.parent) {
        if (current.type === 'call_expression' || current.type === 'call') return /^(?:JSON\.stringify|json\.dumps)$/.test(current.childForFieldName('function')?.text || '');
        if (/statement|declaration|function/.test(current.type)) return false;
    }
    return false;
}

/** `return (req) => …` hands out code (a request handler), not the data that code may touch. */
function returnsFunction(node: any): boolean {
    const value = node.type === 'return_statement' ? node.namedChildren[0] : node;
    return Boolean(value) && FUNCTION_SCOPES.has(value.type);
}

const LOOKUP_METHODS = new Set(['find', 'findIndex', 'findLast', 'filter', 'map', 'flatMap', 'some', 'every', 'forEach', 'includes', 'indexOf', 'lastIndexOf', 'has', 'startsWith', 'endsWith', 'startswith', 'endswith']);

/** A string data can be written to: not a separator, a mode such as "w", or a web address. */
function isFilePath(text: string): boolean {
    return /\w/.test(text) && !/^(?:https?|wss?):\/\//i.test(text) && (/[\\/]/.test(text) || /\.\w{1,8}$/.test(text));
}

/** The return statements of this function, not of functions defined inside it. */
function ownReturns(node: any, out: any[]): void {
    for (const child of node.namedChildren) {
        if (child.type === 'return_statement') out.push(child);
        else if (!FUNCTION_SCOPES.has(child.type)) ownReturns(child, out);
    }
}

const FUNCTION_SCOPES = new Set([
    'function_definition', 'lambda',
    'function_declaration', 'generator_function_declaration', 'function_expression', 'function', 'generator_function', 'arrow_function', 'method_definition',
]);

/**
 * Which variable a name means: `data` in one function is not `data` in another
 * (bundled files reuse short names thousands of times). A name no enclosing
 * function declares is shared by the whole file. Python's `self` belongs to its
 * class, so a value kept on it in one method is seen in the others.
 */
function nameScopes(root: any): (identifier: any) => string {
    const declared = new Map<number, Set<string>>();
    const shared = new Map<number, Set<string>>();
    const classScopes = new Set<number>();
    const uses: Array<{ node: any; scopes: number[] }> = [];
    const visit = (node: any, scopes: number[], classes: number[]) => {
        const scope = scopes[scopes.length - 1];
        const declare = (target: any, at = scope) => {
            if (at === undefined || !target) return;
            for (const found of identifiersIn(target)) {
                // obj.attr = … and list[i] = … change a variable, they do not make one.
                if (/^(?:attribute|member_expression|subscript|subscript_expression)$/.test(found.parent?.type || '')) continue;
                if (!declared.has(at)) declared.set(at, new Set());
                declared.get(at)!.add(found.text);
            }
        };
        let inner = scopes;
        let innerClasses = classes;
        if (FUNCTION_SCOPES.has(node.type)) {
            inner = [...scopes, node.id];
            const params = node.childForFieldName('parameters') || node.childForFieldName('parameter');
            declare(params, node.id);
            const owner = classes[classes.length - 1];
            const first = params?.namedChildren[0];
            if (node.type === 'function_definition' && owner !== undefined && /^(?:self|cls)$/.test(first?.text || '')) {
                declared.get(node.id)?.delete(first.text);
                declare(first, owner);
            }
        } else if (node.type === 'class_definition') {
            inner = [...scopes, node.id];
            innerClasses = [...classes, node.id];
            classScopes.add(node.id);
        } else if (node.type === 'variable_declarator') {
            declare(node.childForFieldName('name'));
        } else if (node.type === 'assignment' || node.type === 'for_statement' || node.type === 'for_in_statement') {
            // JS `for (x of …)` without const/let reuses an outer x.
            if (node.type !== 'for_in_statement' || node.childForFieldName('kind')) declare(node.childForFieldName('left'));
        } else if (node.type === 'as_pattern') {
            declare(node.childForFieldName('alias'));
        } else if (node.type === 'catch_clause') {
            declare(node.childForFieldName('parameter'));
        } else if ((node.type === 'global_statement' || node.type === 'nonlocal_statement') && scope !== undefined) {
            if (!shared.has(scope)) shared.set(scope, new Set());
            for (const found of node.namedChildren) shared.get(scope)!.add(found.text);
        } else if (/^(?:identifier|shorthand_property_identifier(?:_pattern)?)$/.test(node.type)) {
            uses.push({ node, scopes });
        }
        for (const child of node.namedChildren) visit(child, inner, innerClasses);
    };
    visit(root, [], []);
    const keys = new Map<number, string>();
    for (const { node, scopes } of uses) {
        const name = node.text;
        const owner = [...scopes].reverse().find(scope => declared.get(scope)?.has(name) && !shared.get(scope)?.has(name));
        keys.set(node.id, owner === undefined ? name : `${classScopes.has(owner) ? 'c' : 'f'}${owner}:${name}`);
    }
    return identifier => keys.get(identifier.id) ?? identifier.text;
}

function identifiersIn(node: any): any[] {
    if (!node) return [];
    if (node.type === 'identifier' || node.type === 'shorthand_property_identifier_pattern') return [node];
    const out: any[] = [];
    walk(node, child => {
        if (child.type === 'identifier' || child.type === 'shorthand_property_identifier_pattern') {
            const parent = child.parent;
            // obj.attr = … taints obj, not attr.
            if (parent && (parent.type === 'attribute' || parent.type === 'member_expression') && parent.childForFieldName('object')?.id !== child.id) return;
            out.push(child);
        }
    });
    return out;
}

function calleeName(call: any): string {
    const fn = call.childForFieldName('function');
    if (!fn) return '';
    if (fn.type === 'identifier') return fn.text;
    return (fn.childForFieldName('attribute') || fn.childForFieldName('property'))?.text || '';
}

function stripQuotes(text: string): string {
    return text.replace(/^[rbuf]*(['"`]{1,3})([\s\S]*)\1$/i, '$2');
}

function stringConstants(node: any): string[] {
    const out: string[] = [];
    walk(node, child => {
        if (child.type === 'string') out.push(stripQuotes(child.text));
    });
    return out;
}
