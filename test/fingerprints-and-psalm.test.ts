import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { addFingerprints, hashLines } from '../src/fingerprints';
import { buildPsalmConfig } from '../src/psalm-config';
import type { SarifRun } from '../src/types';
import { TEST_DIR } from './paths';

test('hashLines matches codeql-action fingerprint on fixtures/terraform/insecure.tf line 12', () => {
  const tfPath = path.join(TEST_DIR, 'fixtures', 'terraform', 'insecure.tf');
  const text = fs.readFileSync(tfPath, 'utf8');
  const hashes = new Map<number, string>();
  hashLines(text, (ln, hash) => hashes.set(ln, hash));
  assert.strictEqual(hashes.get(12), 'cf7a5dc46f9bab14:1');
});

test('hashLines normalizes CRLF and spaces and counts duplicate line hashes', () => {
  const block = 'resource "aws_s3_bucket" "b" { bucket = "' + 'x'.repeat(80) + '" }';
  const lfHashes = new Map<number, string>();
  const crlfHashes = new Map<number, string>();
  hashLines(block + '\n' + block + '\n', (ln, hash) => lfHashes.set(ln, hash));
  hashLines('  ' + block.replace(/ /g, '\t') + '\r\n' + block + '\r\n', (ln, hash) => crlfHashes.set(ln, hash));
  assert.strictEqual(lfHashes.get(1), crlfHashes.get(1));
  assert.strictEqual(lfHashes.get(2), crlfHashes.get(2));
  assert.ok(lfHashes.get(1)?.endsWith(':1'));
  assert.ok(lfHashes.get(2)?.endsWith(':2'));
  assert.strictEqual(lfHashes.get(1)?.split(':')[0], lfHashes.get(2)?.split(':')[0]);
});

test('addFingerprints populates primaryLocationLineHash for readable files and skips missing ones', () => {
  const runs: SarifRun[] = [
    {
      tool: { driver: { name: 'Trivy' } },
      results: [
        {
          ruleId: 'AWS-0107',
          level: 'error',
          message: { text: 'open ssh' },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'terraform/insecure.tf' }, region: { startLine: 12 } } }]
        },
        {
          ruleId: 'AWS-9999',
          level: 'warning',
          message: { text: 'missing' },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'does-not-exist.tf' }, region: { startLine: 1 } } }]
        }
      ]
    }
  ];
  addFingerprints(runs, path.join(TEST_DIR, 'fixtures'));
  assert.strictEqual(runs[0].results[0].partialFingerprints?.primaryLocationLineHash, 'cf7a5dc46f9bab14:1');
  assert.strictEqual(runs[0].results[1].partialFingerprints, undefined);
});

test('buildPsalmConfig escapes XML characters and ignores vendored directories', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gfp-psalm-cfg-'));
  try {
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'vendor', 'pkg'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'a & b', 'node_modules'), { recursive: true });
    const xml = buildPsalmConfig(dir);
    assert.ok(xml.includes('<directory name="' + path.resolve(dir) + '" />'));
    assert.ok(xml.includes('<ignoreFiles allowMissingFiles="true">'));
    assert.ok(xml.includes('vendor" />'));
    assert.ok(xml.includes('a &amp; b'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
