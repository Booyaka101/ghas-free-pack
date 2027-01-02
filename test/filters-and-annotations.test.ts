import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import Ajv from 'ajv';
import {
  buildAnnotationLines,
  buildMarkdown,
  escapeData,
  escapeProperty,
  mdEscape
} from '../src/comment';
import {
  MAX_SHEBANG_BYTES,
  compileExcludeMatchers,
  isExcluded,
  isShellShebangBuffer,
  isShellShebangFile,
  normalizeRelPath,
  parseExcludePatterns,
  parsePositiveLine,
  stripWorkspacePrefix
} from '../src/filters';
import { fetchPrChangedFiles, gitChangedFiles, request, resolveChangedFiles } from '../src/github';
import { generateSarif } from '../src/sarif';
import type { SarifResult } from '../src/types';
import { TEST_DIR } from './paths';

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitRepo(dir: string, files: Record<string, string>) {
  const git = (args: string[]): Buffer =>
    execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com'].concat(args), {
      cwd: dir,
      stdio: ['ignore', 'pipe', 'pipe']
    });
  git(['init', '-b', 'main']);
  for (const rel of Object.keys(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, files[rel]);
  }
  git(['add', '.']);
  git(['commit', '-m', 'base']);
  const baseSha = git(['rev-parse', 'HEAD']).toString().trim();
  git(['checkout', '-b', 'feature']);
  return { git, baseSha };
}

test('parseExcludePatterns handles commas, newlines, spaces, trailing slashes and empty entries', () => {
  assert.deepStrictEqual(
    parseExcludePatterns(' , legacy/** ,\n\n ./scripts/vendor/*.sh , /docs/ ,'),
    ['legacy/**', 'scripts/vendor/*.sh', 'docs/**']
  );
  assert.deepStrictEqual(parseExcludePatterns(''), []);
});

test('exclude-paths glob matcher handles **, *, ?, spaces, and regex metacharacters', () => {
  const matchers = compileExcludeMatchers(
    'legacy/**,scripts/vendor/*.sh,**/*.tofu,my dir/a (1)/[x]?.sh,docs/'
  );
  assert.strictEqual(isExcluded('legacy/old.sh', matchers), true);
  assert.strictEqual(isExcluded('legacy/a/b/old.sh', matchers), true);
  assert.strictEqual(isExcluded('my-legacy/old.sh', matchers), false);
  assert.strictEqual(isExcluded('scripts/vendor/a.sh', matchers), true);
  assert.strictEqual(isExcluded('scripts/vendor/sub/a.sh', matchers), false);
  assert.strictEqual(isExcluded('main.tofu', matchers), true);
  assert.strictEqual(isExcluded('infra/sub/main.tofu', matchers), true);
  assert.strictEqual(isExcluded('my dir/a (1)/[x]1.sh', matchers), true);
  assert.strictEqual(isExcluded('my dir/a (1)/[x]12.sh', matchers), false);
  assert.strictEqual(isExcluded('docs/readme.md', matchers), true);
  assert.strictEqual(isExcluded('./legacy/old.sh', matchers), true);
  assert.strictEqual(normalizeRelPath('C:\\repo\\bin\\deploy', 'C:/repo'), 'bin/deploy');
  assert.strictEqual(stripWorkspacePrefix('/abs/path.sh', '/'), '/abs/path.sh');
  assert.strictEqual(parsePositiveLine(Infinity), 1);
  assert.strictEqual(parsePositiveLine(-5), 1);
  assert.strictEqual(parsePositiveLine(NaN), 1);
  assert.strictEqual(parsePositiveLine('42'), 42);
});

test('shebang detection accepts POSIX/Bash shebangs and rejects non-shell, binary, oversized, and excluded names', () => {
  const yes = [
    '#!/bin/sh\necho ok\n',
    '#!/bin/bash -eu\necho ok\n',
    '#!/usr/bin/bash\necho ok\n',
    '#!/usr/local/bin/bash\necho ok\n',
    '#!/bin/dash\necho ok\n',
    '#!/bin/ksh\necho ok\n',
    '#!/bin/ash\necho ok\n',
    '#!/usr/bin/env sh\necho ok\n',
    '#!/usr/bin/env bash\necho ok\n',
    '#!/usr/bin/env -S bash -euo pipefail\necho ok\n',
    '#!/usr/bin/env -S /bin/bash\necho ok\n',
    '#!/bin/sh\r\necho ok\r\n',
    '#! /bin/sh'
  ];
  const no = [
    '#!/usr/bin/env python3\nprint(1)\n',
    '#!/usr/bin/env node\nconsole.log(1)\n',
    '#!/bin/zsh\necho nope\n',
    '#!/usr/bin/env bashfoo\necho nope\n',
    'echo no shebang\n'
  ];
  for (const s of yes) {
    assert.strictEqual(isShellShebangBuffer(Buffer.from(s)), true, 'expected true for ' + JSON.stringify(s));
  }
  for (const s of no) {
    assert.strictEqual(isShellShebangBuffer(Buffer.from(s)), false, 'expected false for ' + JSON.stringify(s));
  }
  assert.strictEqual(isShellShebangBuffer(Buffer.from('#!/bin/sh\n\x00binary')), false);

  const dir = makeTmpDir('gfp-shebang-');
  try {
    const ok = path.join(dir, 'deploy');
    const spaced = path.join(dir, 'my deploy script');
    const bin = path.join(dir, 'binary-tool');
    const big = path.join(dir, 'oversized');
    const php = path.join(dir, 'script.php');
    const tf = path.join(dir, 'main.tf');
    const tofu = path.join(dir, 'main.tofu');
    const df = path.join(dir, 'Dockerfile');
    const dfExt = path.join(dir, 'Dockerfile.prod');
    const sh = path.join(dir, 'regular.sh');

    fs.writeFileSync(ok, '#!/usr/bin/env bash\nexport $FOO\n');
    fs.writeFileSync(spaced, '#!/bin/sh\nexport $BAR\n');
    fs.writeFileSync(bin, Buffer.concat([Buffer.from('#!/bin/sh\n'), Buffer.from([0, 1, 2])]));
    fs.writeFileSync(big, '#!/bin/sh\n' + '#'.repeat(MAX_SHEBANG_BYTES));
    for (const p of [php, tf, tofu, df, dfExt, sh]) fs.writeFileSync(p, '#!/bin/sh\necho hi\n');

    assert.strictEqual(isShellShebangFile(ok), true);
    assert.strictEqual(isShellShebangFile(spaced), true);
    assert.strictEqual(isShellShebangFile(bin), false);
    assert.strictEqual(isShellShebangFile(big), false);
    for (const p of [php, tf, tofu, df, dfExt, sh]) assert.strictEqual(isShellShebangFile(p), false, p);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('annotation escaping and capping prioritize errors and emit a single truncation notice', () => {
  assert.strictEqual(escapeData('50% bad\r\nline2'), '50%25 bad%0D%0Aline2');
  assert.strictEqual(escapeProperty('dir:a,b%c\r\n'), 'dir%3Aa%2Cb%25c%0D%0A');
  assert.strictEqual(mdEscape('a\\|b\rc\nd'), 'a\\\\\\|b c d');

  const errorResults: SarifResult[] = Array.from({ length: 12 }, (_, i) => ({
    ruleId: 'SC2163',
    level: 'error',
    message: { text: 'err ' + i + ' 100%\nnext' },
    locations: [{ physicalLocation: { artifactLocation: { uri: 'bin/a:b,c ' + i }, region: { startLine: i + 1 } } }]
  }));
  const warnResults: SarifResult[] = Array.from({ length: 11 }, (_, i) => ({
    ruleId: 'DL3002',
    level: 'warning',
    message: { text: 'warn ' + i },
    locations: [{ physicalLocation: { artifactLocation: { uri: 'Dockerfile' }, region: { startLine: i + 1 } } }]
  }));
  const noteResults: SarifResult[] = [
    {
      ruleId: 'SC2034',
      level: 'note',
      message: { text: 'unused' },
      locations: [{ physicalLocation: { artifactLocation: { uri: 'a.sh' }, region: { startLine: 1 } } }]
    }
  ];

  const lines = buildAnnotationLines({
    runs: [
      { tool: { driver: { name: 'Hadolint' } }, results: warnResults.concat(noteResults) },
      { tool: { driver: { name: 'ShellCheck' } }, results: errorResults }
    ]
  });

  assert.strictEqual(lines.length, 21);
  assert.ok(lines.slice(0, 10).every((l) => l.startsWith('::error ')));
  assert.ok(lines.slice(10, 20).every((l) => l.startsWith('::warning ')));
  assert.ok(lines[0].includes('file=bin/a%3Ab%2Cc 0,line=1,title=ShellCheck SC2163::err 0 100%25%0Anext'));
  assert.strictEqual(
    lines[20],
    '::notice::Annotations capped at 10 error(s) and 10 warning(s) per step; 2 error(s) and 1 warning(s) omitted (see PR comment or job summary).'
  );
  assert.ok(lines.every((l) => !l.includes('SC2034')));

  const md = buildMarkdown({ runs: [] }, { changedFilesOnly: true, changedFileCount: 2, prNumber: 7 });
  assert.ok(md.includes('Scoped to 2 changed file(s) in PR #7.'));
  assert.ok(md.includes('No issues found'));
});

test('fetchPrChangedFiles paginates, handles renames, skips removed files, and falls back on errors', async () => {
  const page1 = Array.from({ length: 100 }, (_, i) => ({ filename: 'src/f' + i + '.sh', status: 'modified' }));
  const page2 = [
    { filename: 'bin/new deploy', previous_filename: 'bin/old deploy', status: 'renamed' },
    { filename: 'gone.sh', status: 'removed' }
  ];
  let mode = 'ok';
  const server = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (mode === 'fail') {
      res.writeHead(500);
      res.end(JSON.stringify({ message: 'boom' }));
      return;
    }
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const page = parseInt(u.searchParams.get('page') || '1', 10);
    res.writeHead(200);
    res.end(JSON.stringify(page === 1 ? page1 : page2));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  try {
    const env: NodeJS.ProcessEnv = {
      'INPUT_GITHUB-TOKEN': 'tok',
      GITHUB_REPOSITORY: 'org/repo',
      GITHUB_API_URL: 'http://127.0.0.1:' + port
    };
    const files = await fetchPrChangedFiles(9, env);
    assert.ok(Array.isArray(files));
    assert.strictEqual(files.length, 101);
    assert.strictEqual(files[100], 'bin/new deploy');
    assert.strictEqual(files.includes('gone.sh'), false);

    mode = 'fail';
    const failed = await fetchPrChangedFiles(9, env);
    assert.strictEqual(failed, null);

    const badUrl = await request('GET', 'not-a-valid-url');
    assert.strictEqual(badUrl.status, 0);
    assert.strictEqual(badUrl.body, null);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('gitChangedFiles handles renames, spaces, deletions, and sarif filtering recalculates counts', async () => {
  const ws = makeTmpDir('gfp-git-');
  const tmp = makeTmpDir('gfp-tmp-');
  try {
    const { git, baseSha } = initGitRepo(ws, {
      'legacy/old.sh': '#!/bin/bash\nexport $OLD\n',
      'old name.sh': '#!/bin/bash\nexport $REN\n',
      'delete.sh': '#!/bin/bash\nexport $DEL\n'
    });
    fs.mkdirSync(path.join(ws, 'bin'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'infra'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'bin', 'deploy'), '#!/usr/bin/env bash\n\nexport $FOO\n');
    fs.writeFileSync(path.join(ws, 'infra', 'main.tofu'), 'resource "aws_security_group" "s" {}\n');
    git(['mv', 'old name.sh', 'bin/new name.sh']);
    git(['rm', 'delete.sh']);
    git(['add', '.']);
    git(['commit', '-m', 'pr changes']);

    const event = { pull_request: { number: 42, base: { ref: 'main', sha: baseSha } } };
    const changed = gitChangedFiles(ws, event, {});
    assert.ok(Array.isArray(changed));
    assert.deepStrictEqual(changed.sort(), ['bin/deploy', 'bin/new name.sh', 'infra/main.tofu']);

    const nonPr = await resolveChangedFiles(ws, { ref: 'refs/heads/main' }, { GITHUB_EVENT_NAME: 'push' });
    assert.strictEqual(nonPr.active, false);
    assert.strictEqual(nonPr.reason, 'non-pr');

    fs.writeFileSync(
      path.join(tmp, 'sc.json'),
      JSON.stringify([
        { file: './legacy/old.sh', line: 2, level: 'error', code: 2163, message: 'old' },
        { file: './bin/deploy', line: 3, level: 'error', code: 2163, message: 'deploy' },
        { file: './bin/new name.sh', line: 2, level: 'warning', code: 2086, message: 'renamed' }
      ])
    );
    fs.writeFileSync(
      path.join(tmp, 'tv.json'),
      JSON.stringify({
        Results: [
          {
            Target: 'infra/main.tofu',
            Misconfigurations: [
              {
                ID: 'AWS-0107',
                Status: 'FAIL',
                Severity: 'HIGH',
                Message: 'open ssh',
                CauseMetadata: { StartLine: 12 }
              }
            ]
          }
        ]
      })
    );

    const out = await generateSarif({
      workspace: ws,
      tmpDir: tmp,
      event,
      env: { 'INPUT_CHANGED-FILES-ONLY': 'true', 'INPUT_EXCLUDE-PATHS': 'bin/new name.sh' }
    });
    assert.strictEqual(out.counts.errors, 2);
    assert.strictEqual(out.counts.warnings, 0);
    assert.strictEqual(out.counts.total, 2);
    assert.strictEqual(out.scanMeta.changedFilesOnly, true);
    assert.strictEqual(out.scanMeta.changedFileCount, 3);
    assert.strictEqual(out.scanMeta.changedFilesSource, 'git');
    assert.strictEqual(out.scanMeta.filteredOut, 2);

    const scRun = out.sarif.runs.find((r) => r.tool.driver.name === 'ShellCheck');
    assert.ok(scRun);
    assert.strictEqual(scRun.results.length, 1);
    assert.strictEqual(scRun.results[0].locations[0].physicalLocation.artifactLocation.uri, 'bin/deploy');

    fs.rmSync(path.join(tmp, 'sc.json'));
    fs.rmSync(path.join(tmp, 'tv.json'));
    const emptyOut = await generateSarif({
      workspace: ws,
      tmpDir: tmp,
      changedFilesOnly: 'true',
      changedFiles: ['README.md'],
      prNumber: 43
    });
    assert.strictEqual(emptyOut.counts.total, 0);
    assert.deepStrictEqual(emptyOut.sarif.runs, []);
    const schema = JSON.parse(fs.readFileSync(path.join(TEST_DIR, 'sarif-schema-2.1.0.json'), 'utf8')) as object;
    const validate = new Ajv({ strict: false, allErrors: true, validateFormats: false }).compile(schema);
    assert.strictEqual(validate(emptyOut.sarif), true);
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
