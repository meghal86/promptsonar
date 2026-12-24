import {
    createConnection,
    TextDocuments,
    Diagnostic,
    DiagnosticSeverity,
    ProposedFeatures,
    InitializeParams,
    TextDocumentSyncKind,
    InitializeResult,
    CodeAction,
    CodeActionKind,
    Command,
    CodeLens
} from 'vscode-languageserver/node';
import { TextDocument } from 'vscode-languageserver-textdocument';
import * as path from 'path';
import { isMcpConfigFile, isScannable } from '../shared/detection';
import { isScriptFile, threatDiagnostics } from '../shared/threats';
// @ts-ignore
import { parseFile, evaluatePrompt, auditMcpConfig, scanCodeForThreats, loadCodeCapabilityGrammars, CODE_THREAT_REMEDIATION } from '@promptsonar/core';

// Python and JS/TS grammars load asynchronously once; behaviour checks on
// scripts wait for them. Shell scripts and instructions need no grammar.
const grammarsReady: Promise<void> = Promise.resolve(loadCodeCapabilityGrammars()).catch((error: unknown) => {
    console.error('PromptSonar: could not load parser grammars; script checks for Python/JS are off.', error);
});

/** Diagnostics for credential exfiltration, download-and-execute and other script/instruction threats. */
async function scriptThreatDiagnostics(filePath: string, text: string): Promise<Diagnostic[]> {
    await grammarsReady;
    try {
        return threatDiagnostics(scanCodeForThreats(filePath, text), CODE_THREAT_REMEDIATION).map(item => ({
            severity: item.level === 'error' ? DiagnosticSeverity.Error : DiagnosticSeverity.Warning,
            range: { start: { line: item.line, character: item.character }, end: { line: item.line, character: Number.MAX_VALUE } },
            message: item.message,
            source: 'PromptSonar',
            code: item.code,
        }));
    } catch (error) {
        console.error('PromptSonar script check failed:', error);
        return [];
    }
}

const connection = createConnection(ProposedFeatures.all);
const documents: TextDocuments<TextDocument> = new TextDocuments(TextDocument);
const validationTimers = new Map<string, NodeJS.Timeout>();
const DEFAULT_DEBOUNCE_MS = 300;
const DEFAULT_MAX_FILE_SIZE_BYTES = 1048576;

connection.onInitialize((params: InitializeParams) => {
    const result: InitializeResult = {
        capabilities: {
            textDocumentSync: TextDocumentSyncKind.Incremental,
            codeActionProvider: true,
            codeLensProvider: { resolveProvider: false }
        }
    };
    return result;
});

// Handle requestValidation from file open/save
connection.onNotification('promptsonar/requestValidation', async (params: { uri: string }) => {
    const doc = documents.get(params.uri);
    if (doc) {
        await validateTextDocument(doc);
    }
});


documents.onDidChangeContent(change => {
    scheduleValidation(change.document);
});

function filePathFromUri(uri: string): string {
    return decodeURIComponent(uri.replace(/^file:\/\//, ''));
}

function scheduleValidation(textDocument: TextDocument): void {
    const existing = validationTimers.get(textDocument.uri);
    if (existing) clearTimeout(existing);
    validationTimers.set(textDocument.uri, setTimeout(() => {
        validationTimers.delete(textDocument.uri);
        validateTextDocument(textDocument);
    }, DEFAULT_DEBOUNCE_MS));
}

async function validateTextDocument(textDocument: TextDocument): Promise<void> {
    const text = textDocument.getText();
    const uri = textDocument.uri;
    const filePath = filePathFromUri(uri);

    const tooLarge = Buffer.byteLength(text, 'utf8') > DEFAULT_MAX_FILE_SIZE_BYTES;
    if (!tooLarge && !isScannable(filePath, text) && isScriptFile(filePath)) {
        // A script that is not a prompt file: behaviour checks only, as the CLI does.
        connection.sendDiagnostics({ uri: textDocument.uri, diagnostics: await scriptThreatDiagnostics(filePath, text) });
        return;
    }
    if (tooLarge || !isScannable(filePath, text)) {
        connection.sendDiagnostics({ uri: textDocument.uri, diagnostics: [] });
        connection.sendNotification('promptsonar/scanResult', { score: null, file: uri, tokenEstimate: 0 });
        return;
    }

    if (isMcpConfigFile(filePath)) {
        try {
            const auditResult = auditMcpConfig(filePath, text);
            const diagnostics: Diagnostic[] = [];

            for (const finding of auditResult.findings) {
                let severity: DiagnosticSeverity = DiagnosticSeverity.Information;
                if (finding.severity === 'critical' || finding.severity === 'high') {
                    severity = DiagnosticSeverity.Error;
                } else if (finding.severity === 'medium') {
                    severity = DiagnosticSeverity.Warning;
                }

                let startLine = 0;
                let endLine = 0;

                if (finding.server && finding.server !== 'global') {
                    const lines = text.split('\n');
                    for (let i = 0; i < lines.length; i++) {
                        if (lines[i].includes(`"${finding.server}"`)) {
                            startLine = i;
                            endLine = i;
                            break;
                        }
                    }
                }

                const message = `[PromptSonar MCP] ${finding.rule_id}: ${finding.message}\nFix: ${finding.fix}`;

                diagnostics.push({
                    severity,
                    range: {
                        start: { line: startLine, character: 0 },
                        end: { line: endLine, character: Number.MAX_VALUE }
                    },
                    message,
                    source: 'PromptSonar MCP',
                    code: finding.rule_id
                });
            }

            connection.sendDiagnostics({ uri: textDocument.uri, diagnostics });
            
            const score = auditResult.risk_score ? Math.max(0, 100 - auditResult.risk_score.score) : (auditResult.status === 'pass' ? 100 : (auditResult.status === 'warn' ? 75 : 45));
            connection.sendNotification('promptsonar/scanResult', { score, file: uri, tokenEstimate: 0 });
            return;
        } catch (mcpErr) {
            console.error("MCP validation error in LSP:", mcpErr);
        }
    }

    try {
        const detectedPrompts = await parseFile({
            filePath,
            content: text,
            language: '' // Auto-detect based on extension inside
        });

        // Read workspace config (mocked reading for MVP)
        const config = { efficiency: { token_budget: 8192 } };

        const diagnostics: Diagnostic[] = [];

        for (const prompt of detectedPrompts) {
            const evaluation = evaluatePrompt({
                text: prompt.text,
                context: { filePath }
            }, config);

            for (const finding of evaluation.findings) {
                let severity: DiagnosticSeverity = DiagnosticSeverity.Information;
                if (finding.severity === "critical" || finding.severity === "high") {
                    severity = DiagnosticSeverity.Error;
                } else if (finding.severity === "medium") {
                    severity = DiagnosticSeverity.Warning;
                }

                // OWASP reference mapping
                let owaspRef = '';
                if (
                    finding.rule_id.startsWith('sec_owasp_llm01') ||
                    finding.rule_id.startsWith('sec_unicode') ||
                    finding.rule_id === 'sec_unbounded_persona' ||
                    finding.rule_id === 'sec_base64_encoded_payload' ||
                    finding.rule_id === 'sec_homoglyph_evasion' ||
                    finding.rule_id === 'sec_zero_width_injection'
                ) owaspRef = 'OWASP LLM01 — Prompt Injection';
                else if (finding.rule_id.startsWith('sec_owasp_llm02')) owaspRef = 'OWASP LLM02 — Sensitive Information Disclosure';
                else if (finding.rule_id === 'sec_unbounded_access') owaspRef = 'OWASP LLM06 — Excessive Agency';
                else if (finding.rule_id === 'sec_rag_injection') owaspRef = 'OWASP LLM08 — Vector and Embedding Weaknesses';

                const docsUrl = `https://github.com/meghal86/promptsonar/wiki/rules/${finding.rule_id}`;

                // Build 5-field hover message
                let message = `[PromptSonar] ${finding.rule_id}`;
                message += `\n${finding.explanation}`;
                if (owaspRef) message += `\n${owaspRef}`;
                if (finding.workflow) {
                    message += `\nWorkflow: ${finding.workflow.path.summary}`;
                }
                message += `\nFix: ${finding.suggested_fix || 'Review and apply best practices.'}`;
                message += `\nDocs: ${docsUrl}`;

                diagnostics.push({
                    severity,
                    range: {
                        start: { line: prompt.startLine - 1, character: 0 },
                        end: { line: prompt.endLine - 1, character: Number.MAX_VALUE }
                    },
                    message,
                    source: 'PromptSonar',
                    code: finding.rule_id
                });
            }
        }

        diagnostics.push(...await scriptThreatDiagnostics(filePath, text));
        connection.sendDiagnostics({ uri: textDocument.uri, diagnostics });

        // Compute average score for status bar
        if (detectedPrompts.length > 0) {
            let totalScore = 0;
            let totalChars = 0;
            // Re-evaluate to get scores directly (or we could have saved them above)
            for (const prompt of detectedPrompts) {
                const evaluation = evaluatePrompt({ text: prompt.text, context: { filePath } }, config);
                totalScore += evaluation.score;
                totalChars += prompt.text.length;
            }
            const avgScore = Math.round(totalScore / detectedPrompts.length);
            const tokenEstimate = Math.ceil(totalChars / 4);
            connection.sendNotification('promptsonar/scanResult', { score: avgScore, file: uri, tokenEstimate });
        } else {
            connection.sendNotification('promptsonar/scanResult', { score: null, file: uri, tokenEstimate: 0 });
        }
    } catch (err) {
        console.error("PromptSonar LSP error:", err);
    }
}

connection.onCodeAction((params) => {
    const codeActions: CodeAction[] = [];
    const textDocument = documents.get(params.textDocument.uri);
    if (!textDocument) return codeActions;

    for (const diag of params.context.diagnostics) {
        const ruleId = diag.code as string;

        // QF-1: "Enforce JSON output" → struct_missing_format_enforcer
        if (ruleId === 'struct_missing_format_enforcer') {
            const insertText = '\nRespond ONLY in valid JSON. No preamble.\nFormat: {[DEFINE_SCHEMA_HERE]}';
            const fix = CodeAction.create(
                'Enforce JSON output',
                {
                    changes: {
                        [params.textDocument.uri]: [{
                            range: { start: diag.range.end, end: diag.range.end },
                            newText: insertText
                        }]
                    }
                },
                CodeActionKind.QuickFix
            );
            fix.diagnostics = [diag];
            codeActions.push(fix);

            // QF-5: "Wrap in delimiters" → struct_missing_format_enforcer
            const wrapFix = CodeAction.create(
                'Wrap in delimiters',
                {
                    changes: {
                        [params.textDocument.uri]: [
                            {
                                range: { start: diag.range.start, end: diag.range.start },
                                newText: '<instructions>'
                            },
                            {
                                range: { start: diag.range.end, end: diag.range.end },
                                newText: '</instructions>'
                            }
                        ]
                    }
                },
                CodeActionKind.QuickFix
            );
            wrapFix.diagnostics = [diag];
            codeActions.push(wrapFix);
        }

        // QF-2: "Add precise persona" → bp_missing_persona + sec_unbounded_persona
        if (ruleId === 'bp_missing_persona' || ruleId === 'sec_unbounded_persona') {
            const personaText = 'You are a [ROLE] who ONLY does [X].\nYou NEVER [Y].\n\n';
            const fix = CodeAction.create(
                'Add precise persona',
                {
                    changes: {
                        [params.textDocument.uri]: [{
                            range: { start: diag.range.start, end: diag.range.start },
                            newText: personaText
                        }]
                    }
                },
                CodeActionKind.QuickFix
            );
            fix.diagnostics = [diag];
            codeActions.push(fix);
        }

        // QF-3: "Add verification checklist" → bp_missing_cot
        if (ruleId === 'bp_missing_cot') {
            const verificationText = '\n\nBefore returning the result:\n1) Validate required inputs.\n2) Check intermediate results against the stated constraints.\n3) Verify the final output format.\n4) Report unresolved assumptions, validation failures, or missing inputs.\n5) Provide a concise verification summary.';
            const fix = CodeAction.create(
                'Add verification checklist',
                {
                    changes: {
                        [params.textDocument.uri]: [{
                            range: { start: diag.range.end, end: diag.range.end },
                            newText: verificationText
                        }]
                    }
                },
                CodeActionKind.QuickFix
            );
            fix.diagnostics = [diag];
            codeActions.push(fix);
        }

        // QF-4 (skipped — LLMLingua license pending): show info instead
        if (ruleId === 'eff_compression_potential') {
            codeActions.push(
                CodeAction.create(
                    '⚡ Compress this prompt (needs LLMLingua installed)',
                    Command.create('⚡ Compress this prompt (needs LLMLingua installed)', 'promptsonar.compress', params.textDocument.uri, diag.range),
                    CodeActionKind.QuickFix
                )
            );
        }

        // QF-5: "Wrap in delimiters" → consist_contradiction
        if (ruleId === 'consist_contradiction') {
            const wrapFix = CodeAction.create(
                'Wrap in delimiters',
                {
                    changes: {
                        [params.textDocument.uri]: [
                            {
                                range: { start: diag.range.start, end: diag.range.start },
                                newText: '<instructions>'
                            },
                            {
                                range: { start: diag.range.end, end: diag.range.end },
                                newText: '</instructions>'
                            }
                        ]
                    }
                },
                CodeActionKind.QuickFix
            );
            wrapFix.diagnostics = [diag];
            codeActions.push(wrapFix);
        }
    }
    return codeActions;
});

connection.onCodeLens(async (params): Promise<CodeLens[]> => {
    try {
        // Fetch configuration state to see if CodeLenses are enabled globally
        const settings = await connection.workspace.getConfiguration('promptsonar');
        if (settings && settings.enableCodeLens === false) {
            return [];
        }
    } catch (e) {
        // Configuration fetching might fail gracefully, proceed with default behavior
    }

    const textDocument = documents.get(params.textDocument.uri);
    if (!textDocument) return [];

    const text = textDocument.getText();
    const filePath = params.textDocument.uri.replace('file://', '');

    try {
        const detectedPrompts = await parseFile({
            filePath,
            content: text,
            language: ''
        });

        const lenses: CodeLens[] = [];
        for (const prompt of detectedPrompts) {
            const startPos = { line: prompt.startLine - 1, character: 0 };
            const endPos = { line: prompt.endLine - 1, character: Number.MAX_VALUE };
            lenses.push({
                range: { start: startPos, end: endPos },
                command: {
                    title: '▶ Run PromptSonar Health Check',
                    command: 'promptsonar.runScan',
                    arguments: [params.textDocument.uri, prompt.startLine, prompt.endLine]
                }
            });
        }
        return lenses;
    } catch (e) {
        return [];
    }
});

documents.listen(connection);
connection.listen();
