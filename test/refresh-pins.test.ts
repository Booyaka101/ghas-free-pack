import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import {
  PHPSTAN_GPG_FPR,
  applyUpdates,
  formatCommitTitle,
  formatPrBody,
  parseArgs,
  parseChecksums,
  readPins,
  resolveRepoRoot,
  verifyValidsig,
  type PinChange
} from '../scripts/refresh-pins';
import { REPO_ROOT } from './paths';

const SAMPLE_DOCKERFILE = [
  'FROM ubuntu:26.04',
  'ARG HADOLINT_VERSION=2.16.1',
  'ARG HADOLINT_SHA256=' + 'a'.repeat(64),
  'ARG HADOLINT_ARM64_SHA256=' + 'b'.repeat(64),
  'ARG PHPSTAN_VERSION=2.4.0',
  'ARG PHPSTAN_SHA256=' + 'c'.repeat(64),
  'ARG TRIVY_VERSION=0.77.0',
  'ARG TRIVY_SHA256=' + 'd'.repeat(64),
  'ARG TRIVY_ARM64_SHA256=' + 'e'.repeat(64),
  '# Bake trivy-checks 2.3.1 in by digest',
  'ARG TRIVY_CHECKS_DIGEST=sha256:' + 'f'.repeat(64)
].join('\n');

const SAMPLE_README = [
  '| Scanner | Version | Source |',
  '|---------|---------|--------|',
  '| Trivy | 0.77.0 | GitHub release tarball |',
  '| Trivy checks | 2.3.1 | OCI digest |',
  '| Hadolint | 2.16.1 | GitHub release binary |',
  '| PHPStan | 2.4.0 | GitHub release phar |'
].join('\n');

test('readPins parses the real repository Dockerfile', () => {
  const dockerfile = fs.readFileSync(path.join(REPO_ROOT, 'Dockerfile'), 'utf8');
  const pins = readPins(dockerfile);
  assert.ok(pins.TRIVY_VERSION);
  assert.ok(pins.HADOLINT_VERSION);
  assert.ok(pins.PHPSTAN_VERSION);
  assert.match(pins.TRIVY_SHA256, /^[0-9a-f]{64}$/);
  assert.match(pins.TRIVY_ARM64_SHA256, /^[0-9a-f]{64}$/);
  assert.match(pins.HADOLINT_SHA256, /^[0-9a-f]{64}$/);
  assert.match(pins.HADOLINT_ARM64_SHA256, /^[0-9a-f]{64}$/);
  assert.match(pins.PHPSTAN_SHA256, /^[0-9a-f]{64}$/);
  assert.match(pins.TRIVY_CHECKS_DIGEST, /^sha256:[0-9a-f]{64}$/);
});

test('readPins throws when a required ARG is missing', () => {
  assert.throws(() => readPins('FROM ubuntu:26.04\nARG TRIVY_VERSION=0.77.0\n'), /Missing ARG/);
});

test('parseChecksums supports standard and binary-mode lines', () => {
  const map = parseChecksums(
    [
      'a'.repeat(64) + '  trivy_0.78.0_Linux-64bit.tar.gz',
      'B'.repeat(64) + ' *./hadolint-linux-arm64',
      ''
    ].join('\n')
  );
  assert.strictEqual(map.get('trivy_0.78.0_Linux-64bit.tar.gz'), 'a'.repeat(64));
  assert.strictEqual(map.get('hadolint-linux-arm64'), 'b'.repeat(64));
});

test('parseChecksums rejects malformed or empty input', () => {
  assert.throws(() => parseChecksums('not-a-checksum file.bin'), /Malformed/);
  assert.throws(() => parseChecksums('\n  \n'), /empty/);
});

test('verifyValidsig accepts direct key and primary subkey fingerprints', () => {
  const direct = `[GNUPG:] VALIDSIG ${PHPSTAN_GPG_FPR} 2026-12-01 1796083200 0 4 0 1 8 00 ${PHPSTAN_GPG_FPR}`;
  const subkey = `[GNUPG:] VALIDSIG ${'1'.repeat(40)} 2026-12-01 1796083200 0 4 0 1 8 00 ${PHPSTAN_GPG_FPR.toLowerCase()}`;
  assert.strictEqual(verifyValidsig(direct, PHPSTAN_GPG_FPR), true);
  assert.strictEqual(verifyValidsig(subkey, PHPSTAN_GPG_FPR), true);
});

test('verifyValidsig rejects wrong fingerprint or missing VALIDSIG', () => {
  const wrong = `[GNUPG:] VALIDSIG ${'2'.repeat(40)} 2026-12-01 1796083200 0 4 0 1 8 00 ${'3'.repeat(40)}`;
  assert.throws(() => verifyValidsig(wrong, PHPSTAN_GPG_FPR), /No VALIDSIG/);
  assert.throws(() => verifyValidsig('[GNUPG:] BADSIG deadbeef', PHPSTAN_GPG_FPR), /No VALIDSIG/);
});

test('applyUpdates updates all four scanners in Dockerfile and README', () => {
  const result = applyUpdates(SAMPLE_DOCKERFILE, SAMPLE_README, {
    trivy: { version: '0.78.0', amd64Sha256: '1'.repeat(64), arm64Sha256: '2'.repeat(64) },
    hadolint: { version: '2.17.0', amd64Sha256: '3'.repeat(64), arm64Sha256: '4'.repeat(64) },
    phpstan: { version: '2.4.1', sha256: '5'.repeat(64) },
    trivyChecks: { version: '2.4.0', digest: 'sha256:' + '6'.repeat(64) }
  });
  assert.strictEqual(result.changes.length, 4);
  assert.match(result.dockerfile, /ARG TRIVY_VERSION=0\.78\.0/);
  assert.match(result.dockerfile, /ARG HADOLINT_VERSION=2\.17\.0/);
  assert.match(result.dockerfile, /ARG PHPSTAN_VERSION=2\.4\.1/);
  assert.match(result.dockerfile, /Bake trivy-checks 2\.4\.0 in by digest/);
  assert.match(result.dockerfile, new RegExp(`ARG TRIVY_CHECKS_DIGEST=sha256:${'6'.repeat(64)}`));
  assert.match(result.readme, /\| Trivy \| 0\.78\.0 \|/);
  assert.match(result.readme, /\| Trivy checks \| 2\.4\.0 \|/);
  assert.match(result.readme, /\| Hadolint \| 2\.17\.0 \|/);
  assert.match(result.readme, /\| PHPStan \| 2\.4\.1 \|/);
});

test('applyUpdates skips unchanged pins and throws on missing targets', () => {
  const unchanged = applyUpdates(SAMPLE_DOCKERFILE, SAMPLE_README, {
    hadolint: { version: '2.16.1', amd64Sha256: 'a'.repeat(64), arm64Sha256: 'b'.repeat(64) }
  });
  assert.strictEqual(unchanged.changes.length, 0);
  assert.strictEqual(unchanged.dockerfile, SAMPLE_DOCKERFILE);
  assert.throws(
    () =>
      applyUpdates(SAMPLE_DOCKERFILE, '| Other | 1.0.0 | x |', {
        hadolint: { version: '2.17.0', amd64Sha256: '3'.repeat(64), arm64Sha256: '4'.repeat(64) }
      }),
    /Expected exactly 1 match/
  );
});

test('formatCommitTitle and formatPrBody handle 1, 2, and 3+ scanners without em dashes', () => {
  const c1: PinChange[] = [{ scanner: 'Hadolint', from: '2.16.1', to: '2.17.0', verification: 'checksums.sha256' }];
  const c2: PinChange[] = [
    { scanner: 'Trivy', from: '0.77.0', to: '0.78.0', verification: 'verify-asset' },
    { scanner: 'PHPStan', from: '2.4.0', to: '2.4.1', verification: 'GPG' }
  ];
  const c3: PinChange[] = [
    ...c2,
    { scanner: 'trivy-checks', from: 'sha256:old', to: 'sha256:new', version: '2.4.0', verification: 'imagetools' }
  ];
  assert.strictEqual(formatCommitTitle(c1), 'fix: refresh verified Hadolint pin to 2.17.0');
  assert.strictEqual(formatCommitTitle(c2), 'fix: refresh verified Trivy and PHPStan pins');
  assert.strictEqual(formatCommitTitle(c3), 'fix: refresh verified Trivy, PHPStan and trivy-checks pins');
  const body = formatPrBody(c3);
  assert.match(body, /trivy-checks 2\.4\.0/);
  assert.strictEqual(body.includes('\u2014'), false);
});

test('parseArgs validates flags and resolveRepoRoot locates Dockerfile', () => {
  assert.deepStrictEqual(parseArgs(['--check-only', '--output-json', 'out.json']), {
    checkOnly: true,
    outputJson: 'out.json'
  });
  assert.throws(() => parseArgs(['--output-json']), /requires a file path/);
  assert.throws(() => parseArgs(['--output-json', '--check-only']), /requires a file path/);
  assert.throws(() => parseArgs(['--unknown']), /Unknown argument/);
  assert.strictEqual(fs.existsSync(path.join(resolveRepoRoot(), 'Dockerfile')), true);
});
