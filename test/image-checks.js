// Extra runs of the built image, offline and with HOME=/github/home as on a
// GitHub runner: the enable-tfsec alias, Trivy skipping vendor/, and where
// findings inside a downloaded Terraform module get reported.
// Usage: node image-checks.js [image]   (default ghas-free-pack:local)
'use strict';
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const IMAGE = process.argv[2] || 'ghas-free-pack:local';
const DEPRECATION = '::warning::enable-tfsec is deprecated';
const failures = [];

function check(name, cond) {
  console.log((cond ? '  PASS' : '  FAIL') + ' - ' + name);
  if (!cond) failures.push(name);
}

function run(workspace, inputs, artifactDir) {
  const wsPath = path.isAbsolute(workspace) ? workspace : path.join(__dirname, workspace);
  const args = ['run', '--rm', '--network', 'none',
    '-v', wsPath + ':/github/workspace:ro',
    '-e', 'GITHUB_WORKSPACE=/github/workspace',
    '-e', 'HOME=/github/home',
    '-e', 'INPUT_ENABLE-SHELLCHECK=false',
    '-e', 'INPUT_ENABLE-HADOLINT=false'];
  if (artifactDir) args.push('-v', artifactDir + ':/artifacts', '-e', 'GFP_ARTIFACT_DIR=/artifacts');
  Object.keys(inputs).forEach(k => args.push('-e', 'INPUT_' + k + '=' + inputs[k]));
  const r = spawnSync('docker', args.concat(IMAGE), { encoding: 'utf8' });
  if (r.error) throw r.error;
  const log = r.stdout + r.stderr;
  return {
    status: r.status,
    log: log,
    trivyRan: /^trivy: \d+ file\(s\)$/m.test(log),
    psalmRan: /^psalm: \d+ file\(s\)$/m.test(log),
    warnings: log.split(DEPRECATION).length - 1
  };
}

console.log('\n=== image checks (' + IMAGE + ') ===');

// The runner sends every input that has a default, so the current action.yml
// always sets ENABLE-TRIVY, and the 1.0.x one always sets ENABLE-TFSEC instead.
const plain = run('fixtures', { 'ENABLE-TRIVY': 'true' });
check('defaults: Trivy runs, no deprecation warning', plain.trivyRan && plain.warnings === 0);
check('offline with HOME=/github/home: baked checks bundle is used',
  plain.log.indexOf('loading from existing cache') !== -1 && plain.log.indexOf('Falling back to embedded checks') === -1);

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

const freshOutDir = (...parts) => {
  const dir = path.join(__dirname, 'out', ...parts);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  return dir;
};

// Clean PHP file alongside a vulnerable file inside vendor/: Psalm must skip
// vendor/, filter out any note-level type noise, and exit 0.
const psalmCleanWs = freshOutDir('psalm-clean-ws');
const psalmCleanOut = freshOutDir('psalm-clean-out');
fs.mkdirSync(path.join(psalmCleanWs, 'vendor'), { recursive: true });
fs.writeFileSync(path.join(psalmCleanWs, 'ok.php'),
  "<?php\ndeclare(strict_types=1);\necho htmlspecialchars((string)($_GET['name'] ?? ''), ENT_QUOTES, 'UTF-8');\n");
fs.writeFileSync(path.join(psalmCleanWs, 'vendor', 'ignored.php'),
  "<?php\necho $_GET['ignored'];\n");
const psalmClean = run(psalmCleanWs, { 'ENABLE-TRIVY': 'false', 'ENABLE-PSALM': 'true' }, psalmCleanOut);
let psalmCleanRuns = [];
try {
  psalmCleanRuns = JSON.parse(fs.readFileSync(path.join(psalmCleanOut, 'results.sarif'), 'utf8')).runs;
} catch (e) { /* checked below */ }
check('Psalm skips vendor/ and exits 0 on clean PHP code',
  psalmClean.psalmRan && psalmClean.status === 0 &&
  psalmCleanRuns.length === 1 && psalmCleanRuns[0].tool.driver.name === 'Psalm' &&
  psalmCleanRuns[0].results.length === 0);

// Valid repo psalm.xml scoping <projectFiles> to src/ is respected without falling back.
const psalmCfgWs = freshOutDir('psalm-cfg-ws');
const psalmCfgOut = freshOutDir('psalm-cfg-out');
fs.mkdirSync(path.join(psalmCfgWs, 'src'), { recursive: true });
fs.mkdirSync(path.join(psalmCfgWs, 'ignored'), { recursive: true });
fs.writeFileSync(path.join(psalmCfgWs, 'psalm.xml'),
  '<?xml version="1.0"?>\n<psalm errorLevel="8" findUnusedCode="false"><projectFiles><directory name="src" /></projectFiles></psalm>\n');
fs.writeFileSync(path.join(psalmCfgWs, 'src', 'ok.php'),
  "<?php\ndeclare(strict_types=1);\necho htmlspecialchars((string)($_GET['name'] ?? ''), ENT_QUOTES, 'UTF-8');\n");
fs.writeFileSync(path.join(psalmCfgWs, 'ignored', 'bad.php'),
  "<?php\necho $_GET['bad'];\n");
const psalmCfg = run(psalmCfgWs, { 'ENABLE-TRIVY': 'false', 'ENABLE-PSALM': 'true' }, psalmCfgOut);
let psalmCfgRuns = [];
try {
  psalmCfgRuns = JSON.parse(fs.readFileSync(path.join(psalmCfgOut, 'results.sarif'), 'utf8')).runs;
} catch (e) { /* checked below */ }
check('valid repo psalm.xml is respected without fallback',
  psalmCfg.psalmRan && psalmCfg.status === 0 &&
  psalmCfg.log.indexOf('retrying with ephemeral taint-only config') === -1 &&
  psalmCfgRuns.length === 1 && psalmCfgRuns[0].tool.driver.name === 'Psalm' &&
  psalmCfgRuns[0].results.length === 0);

// Repo psalm.xml pointing at a missing vendor/autoload.php falls back cleanly,
// and cross-line taint flows preserve source:line context and valid SARIF codeFlows.
const psalmFallbackWs = freshOutDir('psalm-fallback-ws');
const psalmFallbackOut = freshOutDir('psalm-fallback-out');
fs.writeFileSync(path.join(psalmFallbackWs, 'psalm.xml'),
  '<?xml version="1.0"?>\n<psalm autoloader="vendor/autoload.php"><projectFiles><directory name="." /></projectFiles></psalm>\n');
fs.writeFileSync(path.join(psalmFallbackWs, 'sqli.php'),
  "<?php\n$id = $_GET['id'];\n$c = mysqli_connect('localhost', 'u', 'p', 'd');\nif ($c) { mysqli_query($c, 'SELECT * FROM t WHERE id=' . $id); }\n");
const psalmFallback = run(psalmFallbackWs, { 'ENABLE-TRIVY': 'false', 'ENABLE-PSALM': 'true' }, psalmFallbackOut);
const fallbackSarifPath = path.join(psalmFallbackOut, 'results.sarif');
let psalmFallbackResults = [];
try {
  psalmFallbackResults = JSON.parse(fs.readFileSync(fallbackSarifPath, 'utf8')).runs[0].results;
} catch (e) { /* checked below */ }
const sqliResult = psalmFallbackResults.find(r => r.ruleId === 'TaintedSql');
const sqliFlowLocs = sqliResult && sqliResult.codeFlows && sqliResult.codeFlows[0] &&
  sqliResult.codeFlows[0].threadFlows && sqliResult.codeFlows[0].threadFlows[0] &&
  sqliResult.codeFlows[0].threadFlows[0].locations;
const sarifValid = spawnSync(process.execPath, [path.join(__dirname, 'validate-sarif.js'), fallbackSarifPath], { encoding: 'utf8' });
check('Psalm falls back to ephemeral taint config when repo psalm.xml autoloader is missing',
  psalmFallback.status === 1 && !!sqliResult);
check('cross-line taint flow includes source line and normalized %SRCROOT% codeFlows',
  !!(sqliResult && sqliResult.message && sqliResult.message.text.indexOf('(source: sqli.php:2)') !== -1 &&
    Array.isArray(sqliFlowLocs) && sqliFlowLocs.length > 0 &&
    sqliFlowLocs.every(l => l.location.physicalLocation.artifactLocation.uriBaseId === '%SRCROOT%') &&
    sarifValid.status === 0));

const moduleOut = freshOutDir('module');
run('module-fixture', {}, moduleOut);
let moduleResults = [];
try {
  moduleResults = JSON.parse(fs.readFileSync(path.join(moduleOut, 'results.sarif'), 'utf8')).runs[0].results;
} catch (e) { /* checked below */ }
const ingressAt = dir => {
  const r = moduleResults.find(r => r.ruleId === 'AWS-0107' && r.message.text.indexOf('/modules/' + dir + '/') !== -1);
  const loc = r && r.locations[0].physicalLocation;
  return loc ? loc.artifactLocation.uri + ':' + loc.region.startLine : 'missing';
};
check('downloaded-module finding is reported at the module call (main.tf:4)', ingressAt('sg') === 'main.tf:4');
check('nested module finding is reported at the innermost call in the repo (modules/net/main.tf:1)',
  ingressAt('net.sg') === 'modules/net/main.tf:1', ingressAt('net.sg'));
check('vendor/ is not scanned by Trivy',
  moduleResults.length > 0 && !moduleResults.some(r => r.locations[0].physicalLocation.artifactLocation.uri.indexOf('vendor/') === 0));

console.log('');
if (failures.length) {
  console.error('RESULT: ' + failures.length + ' image check(s) FAILED');
  process.exit(1);
}
console.log('RESULT: all image checks passed');
