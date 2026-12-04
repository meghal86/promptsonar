import { describe, expect, it } from 'vitest';
import * as path from 'path';
import { scanFiles } from '../src/scanner-bridge';
import { PARITY_ROOT, parityExpected, paritySummary } from '../../packages/core/test/fixtures/parityHelpers';

describe('cross-surface parity: GitHub Action', () => {
    it('matches the golden result, including the cross-file credential flow', async () => {
        const results = await scanFiles(PARITY_ROOT, {});
        const entries = results.flatMap(result => result.findings.map((f: any) => ({
            file: path.relative(PARITY_ROOT, result.filePath).split(path.sep).join('/'),
            rule_id: f.rule_id,
            severity: String(f.original_severity || f.severity),
        })));
        expect(paritySummary(entries)).toEqual(parityExpected());
    }, 60_000);
});
