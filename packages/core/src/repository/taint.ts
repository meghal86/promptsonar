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

export function linkedNetworkCalls(root: any, sourceNodes: any[], networkCallNodes: any[], seed: TaintSeed = {}): Set<number> {
    return propagate(root, sourceNodes, seed).linked(networkCallNodes);
}

/** What another file can pick up from this one: credential-returning functions and written paths. */
export function taintSummary(root: any, sourceNodes: any[]): TaintSummary {
    const state = propagate(root, sourceNodes, {});
    return { functions: [...state.ownFunctions], constants: [...state.constants] };
}

function propagate(root: any, sourceNodes: any[], seed: TaintSeed) {
    const sources = new Set(sourceNodes.filter(Boolean).map(node => node.id));
    const names = new Set<string>();
    const functions = new Set<string>(seed.functions || []);
    const constants = new Set<string>(seed.constants || []);
    const ownFunctions = new Set<string>();

    const assignments: Array<{ targets: any; value: any }> = [];
    const functionBodies: Array<{ name: string; body: any; params?: any }> = [];
    const calls: any[] = [];
    // Local names and what was assigned to them (to find a receiver's file path).
    const assignedValues = new Map<string, any[]>();
    const moduleNames = new Set<string>();

    const remember = (targets: any, value: any) => {
        if (!targets || !value) return;
        assignments.push({ targets, value });
        for (const name of identifiersIn(targets)) {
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
    const tainted = (expr: any): boolean => {
        if (!expr) return false;
        let found = false;
        walk(expr, node => {
            if (found) return;
            if (sources.has(node.id)) found = true;
            else if (node.type === 'identifier' && names.has(node.text) && !isAttributeName(node)) found = true;
            // { method: 'POST', body } passes the variable `body`.
            else if (node.type === 'shorthand_property_identifier' && names.has(node.text)) found = true;
            else if ((node.type === 'string' || node.type === 'string_fragment' || node.type === 'string_content') && constants.has(stripQuotes(node.text)) && !isModuleSpecifier(node)) found = true;
            else if ((node.type === 'call' || node.type === 'call_expression') && functions.has(calleeName(node))) found = true;
        });
        return found;
    };

    // Fixpoint, bounded: each pass can only add names, functions or constants.
    for (let pass = 0; pass < 6; pass++) {
        const before = names.size + functions.size + constants.size;
        for (const { targets, value } of assignments) {
            if (tainted(value)) for (const name of identifiersIn(targets)) names.add(name);
        }
        for (const { name, body } of functionBodies) {
            if (functions.has(name) || !body) continue;
            const returns: any[] = [];
            if (body.type !== 'block' && body.type !== 'statement_block') returns.push(body);
            walk(body, node => { if (node.type === 'return_statement') returns.push(node); });
            if (returns.some(tainted)) { functions.add(name); ownFunctions.add(name); }
        }
        for (const call of calls) {
            const args = call.childForFieldName('arguments');
            if (!tainted(args)) continue;
            // A tainted argument to a local function taints its parameters.
            for (const fn of functionBodies) if (fn.name === calleeName(call) && fn.params) for (const name of identifiersIn(fn.params)) names.add(name);
            // Writing tainted data somewhere taints the destination.
            for (const constant of stringConstants(args)) if (constant.includes('/') || constant.includes('\\')) constants.add(constant);
            const fn = call.childForFieldName('function');
            const receiver = fn?.childForFieldName('object');
            if (!receiver) continue;
            if (receiver.type === 'identifier') {
                if (moduleNames.has(receiver.text) || !assignedValues.has(receiver.text)) continue;
                names.add(receiver.text);
                for (const value of assignedValues.get(receiver.text) || []) for (const constant of stringConstants(value)) constants.add(constant);
            } else if (receiver.type === 'call' || receiver.type === 'call_expression') {
                for (const constant of stringConstants(receiver)) constants.add(constant);
            }
        }
        if (names.size + functions.size + constants.size === before) break;
    }

    return {
        ownFunctions,
        constants,
        linked(networkCallNodes: any[]): Set<number> {
            const linked = new Set<number>();
            for (const call of networkCallNodes) {
                const args = call.childForFieldName('arguments');
                if (tainted(args)) linked.add(call.id);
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

function identifiersIn(node: any): string[] {
    if (!node) return [];
    if (node.type === 'identifier' || node.type === 'shorthand_property_identifier_pattern') return [node.text];
    const out: string[] = [];
    walk(node, child => {
        if (child.type === 'identifier' || child.type === 'shorthand_property_identifier_pattern') {
            const parent = child.parent;
            // obj.attr = … taints obj, not attr.
            if (parent && (parent.type === 'attribute' || parent.type === 'member_expression') && parent.childForFieldName('object')?.id !== child.id) return;
            out.push(child.text);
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
