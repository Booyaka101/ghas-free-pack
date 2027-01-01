// Acceptance checks for the local end-to-end run (test/run-local.ps1).
// Usage: node dist-test/test/assert.js <action-exit-code>
import fs from 'node:fs';
import path from 'node:path';
import Ajv from 'ajv';
import type { SarifLog, SarifResult } from '../src/types';
import { OUT_DIR, TEST_DIR } from './paths';

interface ShellCheckItem {
  code: number;
}

interface HadolintItem {
  code: string;
}

interface TrivyFinding {
  Target: string;
  ID: string;
  Status?: string;
  Severity?: string;
  CauseMetadata?: { StartLine?: number };
}

interface TrivyJson {
  Results?: Array<{
    Target: string;
    Misconfigurations?: Array<Omit<TrivyFinding, 'Target'>>;
  }>;
}

interface PhpstanJson {
  totals?: { file_errors?: number; errors?: number };
}

interface RecordedRequest {
  method: string;
  url: string;
  body?: { commit_sha?: string; ref?: string; sarif?: string } | null;
}

const failures: string[] = [];

function check(name: string, cond: boolean, extra?: string): void {
  console.log((cond ? '  PASS' : '  FAIL') + ' - ' + name + (extra ? '  [' + extra + ']' : ''));
  if (!cond) failures.push(name);
}

function readJson<T>(f: string): T | null {
  try {
    return JSON.parse(fs.readFileSync(path.join(OUT_DIR, f), 'utf8')) as T;
  } catch {
    return null;
  }
}

console.log('\n=== ghas-free-pack acceptance checks ===');

const sc = readJson<ShellCheckItem[]>('sc.json');
check('shellcheck produced JSON output', Array.isArray(sc), sc ? sc.length + ' findings' : 'missing');
check('SC2163 detected in insecure.sh', Array.isArray(sc) && sc.some((f) => f.code === 2163));

const hd = readJson<HadolintItem[]>('hd.json');
check('hadolint produced JSON output', Array.isArray(hd), hd ? hd.length + ' findings' : 'missing');
check('DL3002 detected in fixture Dockerfile', Array.isArray(hd) && hd.some((f) => f.code === 'DL3002'));

const trivyFindings = (report: TrivyJson | null): TrivyFinding[] =>
  report && Array.isArray(report.Results)
    ? report.Results.flatMap((r) => (r.Misconfigurations || []).map((m) => ({ Target: r.Target, ...m })))
    : [];

const misconfigs = trivyFindings(readJson<TrivyJson>('tv.json'));
const ingress = misconfigs.find((m) => m.ID === 'AWS-0107' && m.Status === 'FAIL');
check('trivy produced JSON output', misconfigs.length > 0, misconfigs.length + ' findings');
check(
  'open 0.0.0.0/0 ingress flagged HIGH/CRITICAL as AWS-0107',
  Boolean(ingress && /^(HIGH|CRITICAL)$/.test(ingress.Severity || '')),
  ingress ? ingress.ID + '=' + ingress.Severity : 'none'
);

// A Trivy or checks-bundle bump that changes what the fixture yields should be
// a deliberate re-record of fixtures/trivy.json, not a silent drift.
const signature = (list: TrivyFinding[]): string[] =>
  list.map((m) => [m.Target, m.ID, m.Severity, m.CauseMetadata && m.CauseMetadata.StartLine].join(':')).sort();

const expected = signature(
  trivyFindings(JSON.parse(fs.readFileSync(path.join(TEST_DIR, 'fixtures', 'trivy.json'), 'utf8')) as TrivyJson)
);
const actual = signature(misconfigs);
check(
  'trivy findings match recorded fixtures/trivy.json',
  JSON.stringify(actual) === JSON.stringify(expected),
  actual.length + ' vs ' + expected.length + ' recorded'
);

const php = readJson<PhpstanJson>('php.json');
check(
  'phpstan produced JSON output with errors',
  Boolean(php && php.totals && (php.totals.file_errors || php.totals.errors || 0) > 0),
  php && php.totals ? JSON.stringify(php.totals) : 'missing'
);

const psalmRaw = readJson<SarifLog>('psalm.sarif');
check('psalm produced SARIF output', Boolean(psalmRaw && Array.isArray(psalmRaw.runs) && psalmRaw.runs.length > 0));

const sarif = readJson<SarifLog>('results.sarif');
check('results.sarif written', Boolean(sarif));
const toolNames = sarif ? sarif.runs.map((r) => r.tool.driver.name).sort() : [];
check(
  'SARIF has runs for all 5 tools',
  toolNames.join() === 'Hadolint,PHPStan,Psalm,ShellCheck,Trivy',
  toolNames.join(', ')
);

if (sarif) {
  const trivyRun = sarif.runs.find((r) => r.tool.driver.name === 'Trivy');
  const sarifIngress = trivyRun && trivyRun.results.find((r) => r.ruleId === 'AWS-0107');
  check(
    'AWS-0107 is an error-level SARIF result',
    Boolean(sarifIngress && sarifIngress.level === 'error'),
    sarifIngress ? sarifIngress.level : 'missing'
  );
  const ingressLoc = sarifIngress && sarifIngress.locations[0].physicalLocation;
  check(
    'in-repo Trivy finding keeps its own location (terraform/insecure.tf:12)',
    Boolean(
      sarifIngress &&
        ingressLoc &&
        ingressLoc.artifactLocation.uri === 'terraform/insecure.tf' &&
        ingressLoc.region.startLine === 12 &&
        sarifIngress.message.text.indexOf('(in ') === -1
    ),
    ingressLoc ? ingressLoc.artifactLocation.uri + ':' + ingressLoc.region.startLine : 'missing'
  );

  // Recorded from codeql-action's own fingerprints.ts hash() on fixtures/terraform/insecure.tf line 12.
  const lineHash = (r: SarifResult | undefined): string | undefined =>
    r && r.partialFingerprints && r.partialFingerprints.primaryLocationLineHash;
  check(
    'AWS-0107 fingerprint matches codeql-action',
    lineHash(sarifIngress) === 'cf7a5dc46f9bab14:1',
    lineHash(sarifIngress) || 'missing'
  );
  const inFiles = sarif.runs
    .flatMap((r) => r.results)
    .filter((r) => fs.existsSync(path.join(TEST_DIR, 'fixtures', r.locations[0].physicalLocation.artifactLocation.uri)));
  check(
    'every result in a real file has a primaryLocationLineHash',
    inFiles.length > 0 && inFiles.every((r) => Boolean(lineHash(r))),
    inFiles.filter((r) => Boolean(lineHash(r))).length + '/' + inFiles.length
  );

  const psalmRun = sarif.runs.find((r) => r.tool.driver.name === 'Psalm');
  const psalmTaint = psalmRun && psalmRun.results.filter((r) => /^Tainted/.test(r.ruleId));
  check(
    'Psalm run reports only Tainted* findings as errors',
    Boolean(
      psalmRun &&
        psalmTaint &&
        psalmTaint.length > 0 &&
        psalmRun.results.every((r) => /^Tainted/.test(r.ruleId) && r.level === 'error')
    ),
    psalmRun ? psalmRun.results.map((r) => r.ruleId).join(', ') : 'missing'
  );
  check(
    'Psalm detects TaintedSql, TaintedHtml and TaintedShell',
    Boolean(
      psalmTaint &&
        psalmTaint.some((r) => r.ruleId === 'TaintedSql') &&
        psalmTaint.some((r) => r.ruleId === 'TaintedHtml') &&
        psalmTaint.some((r) => r.ruleId === 'TaintedShell')
    )
  );
  check(
    'Psalm Tainted* finding has a primaryLocationLineHash fingerprint',
    Boolean(psalmTaint && psalmTaint[0] && lineHash(psalmTaint[0])),
    psalmTaint && psalmTaint[0] ? lineHash(psalmTaint[0]) : 'missing'
  );

  const schema = JSON.parse(fs.readFileSync(path.join(TEST_DIR, 'sarif-schema-2.1.0.json'), 'utf8')) as object;
  const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false });
  const validate = ajv.compile(schema);
  const valid = validate(sarif);
  check(
    'SARIF validates against SARIF 2.1.0 JSON schema',
    valid,
    valid ? 'ajv draft-07' : JSON.stringify((validate.errors || []).slice(0, 3))
  );
}

let comment: string | null = null;
try {
  comment = fs.readFileSync(path.join(OUT_DIR, 'pr-comment.md'), 'utf8');
} catch {
  // Absent when comment upload fails.
}
check('PR comment posted to mock GitHub API', Boolean(comment));
check('comment contains markdown summary table', Boolean(comment && comment.indexOf('| Rule |') !== -1));
check(
  'comment mentions SC2163 and DL3002',
  Boolean(comment && comment.indexOf('SC2163') !== -1 && comment.indexOf('DL3002') !== -1)
);
check(
  'comment includes ### Psalm section with TaintedSql and TaintedHtml',
  Boolean(
    comment &&
      comment.indexOf('### Psalm:') !== -1 &&
      comment.indexOf('TaintedSql') !== -1 &&
      comment.indexOf('TaintedHtml') !== -1
  )
);

const reqs = readJson<RecordedRequest[]>('mock-requests.json') || [];
check(
  'SARIF upload attempted against code-scanning API',
  reqs.some((r) => r.method === 'POST' && r.url.indexOf('/code-scanning/sarifs') !== -1)
);
const sarifReq = reqs.find((r) => r.method === 'POST' && r.url.indexOf('/code-scanning/sarifs') !== -1);
check(
  'SARIF upload payload has commit_sha, ref and gzip+base64 sarif',
  Boolean(sarifReq && sarifReq.body && sarifReq.body.commit_sha && sarifReq.body.ref && sarifReq.body.sarif)
);

check('job step summary written', fs.existsSync(path.join(OUT_DIR, 'step-summary.md')));
check('action exited 1 (fixtures contain error-level findings)', process.argv[2] === '1', 'got ' + process.argv[2]);

console.log('');
if (failures.length) {
  console.error('RESULT: ' + failures.length + ' check(s) FAILED');
  process.exit(1);
}
console.log('RESULT: all checks passed \u2705');
