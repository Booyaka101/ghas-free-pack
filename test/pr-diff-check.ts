// Container E2E test for the v1.5.0 worked example against mock-github:
// changed-files-only via /pulls/42/files, extensionless shebang script,
// OpenTofu .tofu file, inline annotations, and HTTP 403 SARIF upload message.
// Usage: node dist-test/test/pr-diff-check.js [api-url] [image]
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { SarifLog, ScanCounts } from '../src/types';
import { COMPILED_TEST_DIR, OUT_DIR } from './paths';

const API_URL = process.argv[2] || 'http://127.0.0.1:8898';
const IMAGE = process.argv[3] || 'ghas-free-pack:local';
const PORT = String(new URL(API_URL).port || 8898);
const WORK_DIR = path.join(OUT_DIR, 'pr-diff-e2e');
const WS = path.join(WORK_DIR, 'ws');
const OUT = path.join(WORK_DIR, 'out');
const MOCK_OUT = path.join(WORK_DIR, 'mock');
const failures: string[] = [];

function check(name: string, cond: boolean, extra?: string): void {
  console.log((cond ? '  PASS' : '  FAIL') + ' - ' + name + (extra ? '  [' + extra + ']' : ''));
  if (!cond) failures.push(name);
}

async function waitForMock(url: string): Promise<void> {
  for (let i = 0; i < 20; i++) {
    try {
      await fetch(url + '/');
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  throw new Error('mock-github.js did not start at ' + url);
}

async function main(): Promise<void> {
  fs.rmSync(WORK_DIR, { recursive: true, force: true });
  fs.mkdirSync(path.join(WS, 'legacy'), { recursive: true });
  fs.mkdirSync(path.join(WS, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(WS, 'infra'), { recursive: true });
  fs.mkdirSync(OUT, { recursive: true });
  fs.mkdirSync(MOCK_OUT, { recursive: true });

  fs.writeFileSync(path.join(WS, 'legacy', 'old.sh'), '#!/bin/bash\nexport $OLD\n');
  fs.writeFileSync(path.join(WS, 'bin', 'deploy'), '#!/usr/bin/env bash\n\nexport $FOO\n');
  fs.writeFileSync(
    path.join(WS, 'infra', 'main.tofu'),
    [
      'resource "aws_security_group" "wide_open" {',
      '  name        = "wide-open"',
      '  description = "SSH open to the world"',
      '',
      '  ingress {',
      '    description = "SSH"',
      '    from_port   = 22',
      '    to_port     = 22',
      '    protocol    = "tcp"',
      '    cidr_blocks = ["0.0.0.0/0"]',
      '  }',
      '}',
      ''
    ].join('\n')
  );

  const eventPath = path.join(WORK_DIR, 'event.json');
  fs.writeFileSync(
    eventPath,
    JSON.stringify({
      action: 'synchronize',
      pull_request: {
        number: 42,
        head: { sha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ref: 'pr-diff' },
        base: { ref: 'main' }
      },
      repository: { full_name: 'octo-demo/private-repo' }
    })
  );
  const prFilesPath = path.join(WORK_DIR, 'pr-files.json');
  fs.writeFileSync(
    prFilesPath,
    JSON.stringify([
      { filename: 'bin/deploy', status: 'modified' },
      { filename: 'infra/main.tofu', status: 'added' }
    ])
  );

  const mockEnv: NodeJS.ProcessEnv = {
    ...process.env,
    MOCK_GITHUB_PORT: PORT,
    MOCK_OUT_DIR: MOCK_OUT,
    MOCK_PR_FILES_PATH: prFilesPath,
    MOCK_SARIF_STATUS: '403'
  };
  const mock = spawn(process.execPath, [path.join(COMPILED_TEST_DIR, 'mock-github.js')], {
    env: mockEnv,
    stdio: 'ignore'
  });

  try {
    await waitForMock('http://127.0.0.1:' + PORT);
    const args = ['run', '--rm'];
    if (API_URL.indexOf('127.0.0.1') !== -1 || API_URL.indexOf('localhost') !== -1) {
      args.push('--network', 'host');
    }
    args.push(
      '-v',
      WS + ':/github/workspace:ro',
      '-v',
      eventPath + ':/github/event.json:ro',
      '-v',
      OUT + ':/artifacts',
      '-e',
      'GITHUB_WORKSPACE=/github/workspace',
      '-e',
      'HOME=/github/home',
      '-e',
      'GITHUB_REPOSITORY=octo-demo/private-repo',
      '-e',
      'GITHUB_EVENT_NAME=pull_request',
      '-e',
      'GITHUB_EVENT_PATH=/github/event.json',
      '-e',
      'GITHUB_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      '-e',
      'GITHUB_REF=refs/pull/42/merge',
      '-e',
      'GITHUB_API_URL=' + API_URL,
      '-e',
      'GITHUB_STEP_SUMMARY=/artifacts/step-summary.md',
      '-e',
      'INPUT_GITHUB-TOKEN=local-test-token',
      '-e',
      'INPUT_ENABLE-HADOLINT=false',
      '-e',
      'INPUT_ENABLE-PSALM=false',
      '-e',
      'INPUT_CHANGED-FILES-ONLY=true',
      '-e',
      'INPUT_EMIT-ANNOTATIONS=true',
      '-e',
      'GFP_ARTIFACT_DIR=/artifacts',
      IMAGE
    );

    const r = spawnSync('docker', args, { encoding: 'utf8' });
    if (r.error) throw r.error;
    const log = r.stdout + r.stderr;

    console.log('\n=== PR diff + annotations E2E (' + IMAGE + ') ===');
    const sarif = JSON.parse(fs.readFileSync(path.join(OUT, 'results.sarif'), 'utf8')) as SarifLog;
    const counts = JSON.parse(fs.readFileSync(path.join(OUT, 'counts.json'), 'utf8')) as ScanCounts;
    const comment = fs.readFileSync(path.join(MOCK_OUT, 'pr-comment.md'), 'utf8');
    const uris = sarif.runs.flatMap((run) => run.results.map((res) => res.locations[0].physicalLocation.artifactLocation.uri));

    check('action exited 1 on changed PR findings', r.status === 1, 'exit ' + r.status);
    check('legacy/old.sh excluded from SARIF', !uris.includes('legacy/old.sh'), uris.join(', '));
    check(
      'bin/deploy and infra/main.tofu present in SARIF',
      uris.includes('bin/deploy') && uris.includes('infra/main.tofu'),
      uris.join(', ')
    );
    check('counts reflect only changed PR findings', counts.errors >= 1 && counts.warnings >= 1, JSON.stringify(counts));
    check(
      'emits inline ShellCheck warning annotation for bin/deploy:3',
      log.includes('::warning file=bin/deploy,line=3,title=ShellCheck SC2163::')
    );
    check(
      'emits inline Trivy annotation for infra/main.tofu AWS-0107',
      /::error file=infra\/main\.tofu,line=\d+,title=Trivy AWS-0107::/.test(log)
    );
    check(
      'logs HTTP 403 note mentioning inline workflow annotations',
      log.includes('HTTP 403') && log.includes('Inline workflow annotations')
    );
    check(
      'PR comment header notes PR #42 scope',
      comment.includes('Scoped to 2 changed file(s) in PR #42.') && !comment.includes('legacy/old.sh')
    );
  } finally {
    mock.kill();
  }

  console.log('');
  if (failures.length) {
    console.error('RESULT: ' + failures.length + ' PR diff E2E check(s) FAILED');
    process.exit(1);
  }
  console.log('RESULT: all PR diff E2E checks passed');
}

main().catch((err: unknown) => {
  console.error(err);
  process.exit(1);
});
