// Extra runs of the built image, offline and with HOME=/github/home as on a
// GitHub runner: the enable-tfsec alias, Trivy skipping vendor/, and where
// findings inside a downloaded Terraform module get reported.
// Usage: node dist-test/test/image-checks.js [image]   (default ghas-free-pack:local)
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { SarifLog, SarifResult, SarifRun } from '../src/types';
import { COMPILED_TEST_DIR, OUT_DIR, TEST_DIR } from './paths';

const IMAGE = process.argv[2] || 'ghas-free-pack:local';
const DEPRECATION = '::warning::enable-tfsec is deprecated';
const VALIDATE_SARIF = path.join(COMPILED_TEST_DIR, 'validate-sarif.js');
const failures: string[] = [];

function check(name: string, cond: boolean, extra?: string): void {
  console.log((cond ? '  PASS' : '  FAIL') + ' - ' + name + (extra ? '  [' + extra + ']' : ''));
  if (!cond) failures.push(name);
}

interface RunResult {
  status: number | null;
  log: string;
  trivyRan: boolean;
  psalmRan: boolean;
  warnings: number;
}

function run(workspace: string, inputs: Record<string, string>, artifactDir?: string): RunResult {
  const wsPath = path.isAbsolute(workspace) ? workspace : path.join(TEST_DIR, workspace);
  const args = [
    'run',
    '--rm',
    '--network',
    'none',
    '-v',
    wsPath + ':/github/workspace:ro',
    '-e',
    'GITHUB_WORKSPACE=/github/workspace',
    '-e',
    'HOME=/github/home',
    '-e',
    'INPUT_ENABLE-SHELLCHECK=false',
    '-e',
    'INPUT_ENABLE-HADOLINT=false'
  ];
  if (artifactDir) args.push('-v', artifactDir + ':/artifacts', '-e', 'GFP_ARTIFACT_DIR=/artifacts');
  for (const k of Object.keys(inputs)) args.push('-e', 'INPUT_' + k + '=' + inputs[k]);
  const r = spawnSync('docker', args.concat(IMAGE), { encoding: 'utf8' });
  if (r.error) throw r.error;
  const log = r.stdout + r.stderr;
  return {
    status: r.status,
    log,
    trivyRan: /^trivy: \d+ file\(s\)$/m.test(log),
    psalmRan: /^psalm: \d+ file\(s\)$/m.test(log),
    warnings: log.split(DEPRECATION).length - 1
  };
}

console.log('\n=== image checks (' + IMAGE + ') ===');

const plain = run('fixtures', { 'ENABLE-TRIVY': 'true' });
check('defaults: Trivy runs, no deprecation warning', plain.trivyRan && plain.warnings === 0);
check(
  'offline with HOME=/github/home: baked checks bundle is used',
  plain.log.indexOf('loading from existing cache') !== -1 && plain.log.indexOf('Falling back to embedded checks') === -1
);

const tfsecOn = run('fixtures', { 'ENABLE-TRIVY': 'true', 'ENABLE-TFSEC': 'true' });
check("enable-tfsec: 'true' runs Trivy and warns once", tfsecOn.trivyRan && tfsecOn.warnings === 1);

const tfsecOff = run('fixtures', { 'ENABLE-TRIVY': 'true', 'ENABLE-TFSEC': 'false' });
check("enable-tfsec: 'false' skips Trivy and warns once", !tfsecOff.trivyRan && tfsecOff.warnings === 1);

const trivyOff = run('fixtures', { 'ENABLE-TRIVY': 'false' });
check("enable-trivy: 'false' skips Trivy without a warning", !trivyOff.trivyRan && trivyOff.warnings === 0);

const oldOn = run('fixtures', { 'ENABLE-TFSEC': 'true' });
check('1.0.x action.yml on this image: Trivy runs, no warning', oldOn.trivyRan && oldOn.warnings === 0);

const oldOff = run('fixtures', { 'ENABLE-TFSEC': 'false' });
check("1.0.x action.yml with enable-tfsec: 'false': Trivy skipped, no warning", !oldOff.trivyRan && oldOff.warnings === 0);

check('defaults: Psalm runs offline on read-only workspace', plain.psalmRan);
const psalmOff = run('fixtures', { 'ENABLE-TRIVY': 'false', 'ENABLE-PSALM': 'false' });
check("enable-psalm: 'false' skips Psalm", !psalmOff.psalmRan && psalmOff.status === 0);

const freshOutDir = (...parts: string[]): string => {
  const dir = path.join(OUT_DIR, ...parts);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  return dir;
};

const psalmCleanWs = freshOutDir('psalm-clean-ws');
const psalmCleanOut = freshOutDir('psalm-clean-out');
fs.mkdirSync(path.join(psalmCleanWs, 'vendor'), { recursive: true });
fs.writeFileSync(
  path.join(psalmCleanWs, 'ok.php'),
  "<?php\ndeclare(strict_types=1);\necho htmlspecialchars((string)($_GET['name'] ?? ''), ENT_QUOTES, 'UTF-8');\n"
);
fs.writeFileSync(path.join(psalmCleanWs, 'vendor', 'ignored.php'), "<?php\necho $_GET['ignored'];\n");
const psalmClean = run(psalmCleanWs, { 'ENABLE-TRIVY': 'false', 'ENABLE-PSALM': 'true' }, psalmCleanOut);
let psalmCleanRuns: SarifRun[] = [];
try {
  psalmCleanRuns = (JSON.parse(fs.readFileSync(path.join(psalmCleanOut, 'results.sarif'), 'utf8')) as SarifLog).runs;
} catch {
  // Checked below.
}
check(
  'Psalm skips vendor/ and exits 0 on clean PHP code',
  psalmClean.psalmRan &&
    psalmClean.status === 0 &&
    psalmCleanRuns.length === 1 &&
    psalmCleanRuns[0].tool.driver.name === 'Psalm' &&
    psalmCleanRuns[0].results.length === 0
);

const psalmCfgWs = freshOutDir('psalm-cfg-ws');
const psalmCfgOut = freshOutDir('psalm-cfg-out');
fs.mkdirSync(path.join(psalmCfgWs, 'src'), { recursive: true });
fs.mkdirSync(path.join(psalmCfgWs, 'ignored'), { recursive: true });
fs.writeFileSync(
  path.join(psalmCfgWs, 'psalm.xml'),
  '<?xml version="1.0"?>\n<psalm errorLevel="8" findUnusedCode="false"><projectFiles><directory name="src" /></projectFiles></psalm>\n'
);
fs.writeFileSync(
  path.join(psalmCfgWs, 'src', 'ok.php'),
  "<?php\ndeclare(strict_types=1);\necho htmlspecialchars((string)($_GET['name'] ?? ''), ENT_QUOTES, 'UTF-8');\n"
);
fs.writeFileSync(path.join(psalmCfgWs, 'ignored', 'bad.php'), "<?php\necho $_GET['bad'];\n");
const psalmCfg = run(psalmCfgWs, { 'ENABLE-TRIVY': 'false', 'ENABLE-PSALM': 'true' }, psalmCfgOut);
let psalmCfgRuns: SarifRun[] = [];
try {
  psalmCfgRuns = (JSON.parse(fs.readFileSync(path.join(psalmCfgOut, 'results.sarif'), 'utf8')) as SarifLog).runs;
} catch {
  // Checked below.
}
check(
  'valid repo psalm.xml is respected without fallback',
  psalmCfg.psalmRan &&
    psalmCfg.status === 0 &&
    psalmCfg.log.indexOf('retrying with ephemeral taint-only config') === -1 &&
    psalmCfgRuns.length === 1 &&
    psalmCfgRuns[0].tool.driver.name === 'Psalm' &&
    psalmCfgRuns[0].results.length === 0
);

const psalmFallbackWs = freshOutDir('psalm-fallback-ws');
const psalmFallbackOut = freshOutDir('psalm-fallback-out');
fs.writeFileSync(
  path.join(psalmFallbackWs, 'psalm.xml'),
  '<?xml version="1.0"?>\n<psalm autoloader="vendor/autoload.php"><projectFiles><directory name="." /></projectFiles></psalm>\n'
);
fs.writeFileSync(
  path.join(psalmFallbackWs, 'sqli.php'),
  "<?php\n$id = $_GET['id'];\n$c = mysqli_connect('localhost', 'u', 'p', 'd');\nif ($c) { mysqli_query($c, 'SELECT * FROM t WHERE id=' . $id); }\n"
);
const psalmFallback = run(psalmFallbackWs, { 'ENABLE-TRIVY': 'false', 'ENABLE-PSALM': 'true' }, psalmFallbackOut);
const fallbackSarifPath = path.join(psalmFallbackOut, 'results.sarif');
let psalmFallbackResults: SarifResult[] = [];
try {
  psalmFallbackResults = (JSON.parse(fs.readFileSync(fallbackSarifPath, 'utf8')) as SarifLog).runs[0].results;
} catch {
  // Checked below.
}
const sqliResult = psalmFallbackResults.find((r) => r.ruleId === 'TaintedSql');
const sqliFlowLocs =
  sqliResult &&
  sqliResult.codeFlows &&
  sqliResult.codeFlows[0] &&
  sqliResult.codeFlows[0].threadFlows &&
  sqliResult.codeFlows[0].threadFlows[0] &&
  sqliResult.codeFlows[0].threadFlows[0].locations;
const sarifValid = spawnSync(process.execPath, [VALIDATE_SARIF, fallbackSarifPath], { encoding: 'utf8' });
check(
  'Psalm falls back to ephemeral taint config when repo psalm.xml autoloader is missing',
  psalmFallback.status === 1 && Boolean(sqliResult)
);
check(
  'cross-line taint flow includes source line and normalized %SRCROOT% codeFlows',
  Boolean(
    sqliResult &&
      sqliResult.message &&
      sqliResult.message.text.indexOf('(source: sqli.php:2)') !== -1 &&
      Array.isArray(sqliFlowLocs) &&
      sqliFlowLocs.length > 0 &&
      sqliFlowLocs.every((l) => l.location?.physicalLocation?.artifactLocation?.uriBaseId === '%SRCROOT%') &&
      sarifValid.status === 0
  )
);

const moduleOut = freshOutDir('module');
run('module-fixture', {}, moduleOut);
let moduleResults: SarifResult[] = [];
try {
  moduleResults = (JSON.parse(fs.readFileSync(path.join(moduleOut, 'results.sarif'), 'utf8')) as SarifLog).runs[0].results;
} catch {
  // Checked below.
}
const ingressAt = (dir: string): string => {
  const r = moduleResults.find((item) => item.ruleId === 'AWS-0107' && item.message.text.indexOf('/modules/' + dir + '/') !== -1);
  const loc = r && r.locations[0].physicalLocation;
  return loc ? loc.artifactLocation.uri + ':' + loc.region.startLine : 'missing';
};
check('downloaded-module finding is reported at the module call (main.tf:4)', ingressAt('sg') === 'main.tf:4');
check(
  'nested module finding is reported at the innermost call in the repo (modules/net/main.tf:1)',
  ingressAt('net.sg') === 'modules/net/main.tf:1',
  ingressAt('net.sg')
);
check(
  'vendor/ is not scanned by Trivy',
  moduleResults.length > 0 &&
    !moduleResults.some((r) => r.locations[0].physicalLocation.artifactLocation.uri.indexOf('vendor/') === 0)
);

const extWs = freshOutDir('ext-discovery-ws');
const extOut = freshOutDir('ext-discovery-out');
fs.mkdirSync(path.join(extWs, 'bin'), { recursive: true });
fs.mkdirSync(path.join(extWs, 'legacy'), { recursive: true });
fs.mkdirSync(path.join(extWs, 'infra'), { recursive: true });
fs.writeFileSync(path.join(extWs, 'bin', 'deploy'), '#!/usr/bin/env bash\n\nexport $FOO\n');
fs.writeFileSync(path.join(extWs, 'bin', 'my deploy'), '#!/bin/sh\nexport $BAR\n');
fs.writeFileSync(path.join(extWs, 'bin', 'binary'), Buffer.concat([Buffer.from('#!/bin/sh\n'), Buffer.from([0, 2, 3])]));
fs.writeFileSync(path.join(extWs, 'bin', 'not-shell.php'), '#!/bin/sh\n<?php\necho 1;\n');
fs.writeFileSync(path.join(extWs, 'bin', 'Dockerfile'), '#!/bin/sh\nFROM scratch\n');
fs.writeFileSync(path.join(extWs, 'legacy', 'old.sh'), '#!/bin/bash\nexport $OLD\n');
fs.writeFileSync(
  path.join(extWs, 'infra', 'main.tofu'),
  [
    'resource "aws_security_group" "wide_open" {',
    '  name = "wide-open"',
    '  ingress {',
    '    from_port   = 22',
    '    to_port     = 22',
    '    protocol    = "tcp"',
    '    cidr_blocks = ["0.0.0.0/0"]',
    '  }',
    '}',
    ''
  ].join('\n')
);
const extArgs = [
  'run',
  '--rm',
  '--network',
  'none',
  '-v',
  extWs + ':/github/workspace:ro',
  '-v',
  extOut + ':/artifacts',
  '-e',
  'GITHUB_WORKSPACE=/github/workspace',
  '-e',
  'HOME=/github/home',
  '-e',
  'INPUT_ENABLE-SHELLCHECK=true',
  '-e',
  'INPUT_ENABLE-HADOLINT=false',
  '-e',
  'INPUT_ENABLE-TRIVY=true',
  '-e',
  'INPUT_ENABLE-PSALM=false',
  '-e',
  'INPUT_EXCLUDE-PATHS=legacy/**,\n\n',
  '-e',
  'GFP_ARTIFACT_DIR=/artifacts'
];
const extProc = spawnSync('docker', extArgs.concat(IMAGE), { encoding: 'utf8' });
if (extProc.error) throw extProc.error;
const extLog = extProc.stdout + extProc.stderr;
const extSarif = JSON.parse(fs.readFileSync(path.join(extOut, 'results.sarif'), 'utf8')) as SarifLog;
const extUris = extSarif.runs.flatMap((r) => r.results.map((x) => x.locations[0].physicalLocation.artifactLocation.uri));
check(
  'ShellCheck discovers extensionless shebang scripts and spaces in filenames',
  extUris.includes('bin/deploy') && extUris.includes('bin/my deploy')
);
check(
  'ShellCheck skips binary, .php, Dockerfile, and excluded legacy/ paths',
  !extUris.includes('bin/binary') &&
    !extUris.includes('bin/not-shell.php') &&
    !extUris.includes('bin/Dockerfile') &&
    !extUris.includes('legacy/old.sh')
);
check(
  'Trivy discovers and flags OpenTofu .tofu files',
  extUris.includes('infra/main.tofu') && /::error file=infra\/main\.tofu,line=\d+,title=Trivy AWS-0107::/.test(extLog)
);
check(
  'emit-annotations emits inline ShellCheck warning command',
  extLog.includes('::warning file=bin/deploy,line=3,title=ShellCheck SC2163::')
);

const noAnnotProc = spawnSync('docker', extArgs.concat(['-e', 'INPUT_EMIT-ANNOTATIONS=false', IMAGE]), {
  encoding: 'utf8'
});
if (noAnnotProc.error) throw noAnnotProc.error;
const noAnnotLog = noAnnotProc.stdout + noAnnotProc.stderr;
check(
  'emit-annotations: false suppresses file/line workflow annotations',
  noAnnotLog.indexOf('::error file=') === -1 && noAnnotLog.indexOf('::warning file=') === -1
);

const gitWs = freshOutDir('git-diff-ws');
const gitOut = freshOutDir('git-diff-out');
const gitExec = (args: string[]) =>
  spawnSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com'].concat(args), {
    cwd: gitWs,
    encoding: 'utf8'
  });
fs.mkdirSync(path.join(gitWs, 'legacy'), { recursive: true });
fs.mkdirSync(path.join(gitWs, 'bin'), { recursive: true });
fs.writeFileSync(path.join(gitWs, 'legacy', 'old.sh'), '#!/bin/bash\nexport $OLD\n');
gitExec(['init', '-b', 'main']);
gitExec(['add', '.']);
gitExec(['commit', '-m', 'base']);
const baseSha = gitExec(['rev-parse', 'HEAD']).stdout.trim();
gitExec(['checkout', '-b', 'pr-branch']);
fs.writeFileSync(path.join(gitWs, 'bin', 'deploy'), '#!/usr/bin/env bash\nfor f in $(ls /tmp); do rm $f; done\n');
gitExec(['add', '.']);
gitExec(['commit', '-m', 'add deploy']);
const prEventPath = path.join(gitOut, 'pr-event.json');
fs.writeFileSync(
  prEventPath,
  JSON.stringify({
    pull_request: { number: 7, base: { ref: 'main', sha: baseSha } }
  })
);
const gitRun = spawnSync(
  'docker',
  [
    'run',
    '--rm',
    '--network',
    'none',
    '-v',
    gitWs + ':/github/workspace:ro',
    '-v',
    gitOut + ':/artifacts',
    '-e',
    'GITHUB_WORKSPACE=/github/workspace',
    '-e',
    'HOME=/github/home',
    '-e',
    'GITHUB_EVENT_NAME=pull_request',
    '-e',
    'GITHUB_EVENT_PATH=/artifacts/pr-event.json',
    '-e',
    'INPUT_ENABLE-SHELLCHECK=true',
    '-e',
    'INPUT_ENABLE-HADOLINT=false',
    '-e',
    'INPUT_ENABLE-TRIVY=false',
    '-e',
    'INPUT_ENABLE-PSALM=false',
    '-e',
    'INPUT_CHANGED-FILES-ONLY=true',
    '-e',
    'GFP_ARTIFACT_DIR=/artifacts',
    IMAGE
  ],
  { encoding: 'utf8' }
);
if (gitRun.error) throw gitRun.error;
const gitSarif = JSON.parse(fs.readFileSync(path.join(gitOut, 'results.sarif'), 'utf8')) as SarifLog;
const gitUris = gitSarif.runs.flatMap((r) => r.results.map((x) => x.locations[0].physicalLocation.artifactLocation.uri));
check(
  'changed-files-only falls back to git diff offline',
  gitRun.status === 1 && gitUris.includes('bin/deploy') && !gitUris.includes('legacy/old.sh')
);

const pushRun = spawnSync(
  'docker',
  [
    'run',
    '--rm',
    '--network',
    'none',
    '-v',
    gitWs + ':/github/workspace:ro',
    '-v',
    gitOut + ':/artifacts',
    '-e',
    'GITHUB_WORKSPACE=/github/workspace',
    '-e',
    'HOME=/github/home',
    '-e',
    'GITHUB_EVENT_NAME=push',
    '-e',
    'INPUT_ENABLE-SHELLCHECK=true',
    '-e',
    'INPUT_ENABLE-HADOLINT=false',
    '-e',
    'INPUT_ENABLE-TRIVY=false',
    '-e',
    'INPUT_ENABLE-PSALM=false',
    '-e',
    'INPUT_CHANGED-FILES-ONLY=true',
    '-e',
    'GFP_ARTIFACT_DIR=/artifacts',
    IMAGE
  ],
  { encoding: 'utf8' }
);
if (pushRun.error) throw pushRun.error;
const pushSarif = JSON.parse(fs.readFileSync(path.join(gitOut, 'results.sarif'), 'utf8')) as SarifLog;
const pushUris = pushSarif.runs.flatMap((r) => r.results.map((x) => x.locations[0].physicalLocation.artifactLocation.uri));
check(
  'changed-files-only on push logs notice and scans full repo',
  (pushRun.stdout + pushRun.stderr).includes('::notice::changed-files-only is enabled') &&
    pushUris.includes('legacy/old.sh') &&
    pushUris.includes('bin/deploy')
);

const docsWs = freshOutDir('docs-only-ws');
const docsOut = freshOutDir('docs-only-out');
fs.writeFileSync(path.join(docsWs, 'README.md'), '# docs only\n');
const docsRun = run(docsWs, { 'ENABLE-TRIVY': 'true', 'ENABLE-PSALM': 'true' }, docsOut);
const docsSarifValid = spawnSync(process.execPath, [VALIDATE_SARIF, path.join(docsOut, 'results.sarif')], {
  encoding: 'utf8'
});
check('docs-only workspace exits 0 with valid empty SARIF', docsRun.status === 0 && docsSarifValid.status === 0);

console.log('');
if (failures.length) {
  console.error('RESULT: ' + failures.length + ' image check(s) FAILED');
  process.exit(1);
}
console.log('RESULT: all image checks passed');
