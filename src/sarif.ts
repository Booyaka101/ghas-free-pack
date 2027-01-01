import fs from 'node:fs';
import path from 'node:path';
import {
  compileExcludeMatchers,
  isExcluded,
  normalizeRelPath,
  parseExcludePatterns,
  stripWorkspacePrefix
} from './filters';
import { addFingerprints } from './fingerprints';
import { readEvent, resolveChangedFiles } from './github';
import type {
  ChangedFilesResolution,
  GitHubEvent,
  SarifArtifactLocation,
  SarifCodeFlow,
  SarifLevel,
  SarifLog,
  SarifResult,
  SarifRule,
  SarifRun,
  ScanCounts,
  ScanMeta
} from './types';

interface ShellCheckFinding {
  code: number | string;
  level: string;
  message: string;
  file: string;
  line: number;
}

interface HadolintFinding {
  code: string;
  level: string;
  message: string;
  file: string;
  line: number;
}

interface TrivyOccurrence {
  Filename?: string;
  Location?: { StartLine?: number };
}

interface TrivyMisconfig {
  ID: string;
  Status?: string;
  Severity?: string;
  Message?: string;
  Title?: string;
  Resolution?: string;
  PrimaryURL?: string;
  CauseMetadata?: {
    StartLine?: number;
    Occurrences?: TrivyOccurrence[];
  };
}

interface TrivyTarget {
  Target: string;
  Misconfigurations?: TrivyMisconfig[];
}

interface TrivyReport {
  Results?: TrivyTarget[];
}

interface PhpstanMessage {
  identifier?: string;
  message: string;
  line?: number;
}

interface PhpstanReport {
  files?: Record<string, { messages?: PhpstanMessage[] }>;
  errors?: string[];
}

interface RawPsalmResult {
  ruleId?: string;
  level?: string;
  suppressions?: unknown[];
  message?: { text?: string };
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number };
    };
  }>;
  codeFlows?: SarifCodeFlow[];
}

interface RawPsalmRun {
  tool?: { driver?: { rules?: SarifRule[] } };
  results?: RawPsalmResult[];
}

interface RawPsalmSarif {
  runs?: RawPsalmRun[];
}

export interface GenerateSarifOptions {
  env?: NodeJS.ProcessEnv;
  workspace?: string;
  tmpDir?: string;
  excludePaths?: string;
  changedFilesOnly?: string | boolean;
  changedFiles?: string[];
  prNumber?: number | null;
  event?: GitHubEvent | null;
  writeFiles?: boolean;
}

export interface GenerateSarifOutput {
  sarif: SarifLog;
  counts: ScanCounts;
  scanMeta: ScanMeta;
}

function readJson<T>(file: string): T | null {
  try {
    if (!fs.existsSync(file)) return null;
    const raw = fs.readFileSync(file, 'utf8').trim();
    if (!raw) return null;
    return JSON.parse(raw) as T;
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    console.log('::warning::could not parse ' + file + ': ' + msg);
    return null;
  }
}

export function relativize(p: string | null | undefined, workspace?: string): string {
  if (!p) return 'unknown';
  return stripWorkspacePrefix(p, workspace);
}

function scLevel(level: string | undefined): SarifLevel {
  if (level === 'error') return 'error';
  if (level === 'warning') return 'warning';
  return 'note';
}

function severityLevel(severity: string | undefined): SarifLevel {
  const s = String(severity || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'error';
  if (s === 'MEDIUM') return 'warning';
  return 'note';
}

function makeResult(
  ruleId: string | number,
  level: SarifLevel,
  message: string,
  uri: string | null | undefined,
  startLine: number | string | undefined,
  workspace: string
): SarifResult {
  const parsedLine = typeof startLine === 'number' ? Math.trunc(startLine) : parseInt(String(startLine ?? ''), 10);
  return {
    ruleId: String(ruleId),
    level,
    message: { text: String(message) },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: relativize(uri, workspace), uriBaseId: '%SRCROOT%' },
          region: { startLine: Math.max(1, parsedLine || 1) }
        }
      }
    ]
  };
}

function makeRun(
  name: string,
  informationUri: string,
  results: SarifResult[],
  helpUriFor: (id: string) => string | null
): SarifRun {
  const ruleIds: Record<string, boolean> = {};
  for (const r of results) ruleIds[r.ruleId] = true;
  const rules: SarifRule[] = Object.keys(ruleIds)
    .sort()
    .map((id) => {
      const rule: SarifRule = { id, name: id.replace(/[^A-Za-z0-9]/g, '') };
      const help = helpUriFor(id);
      if (help) rule.helpUri = help;
      return rule;
    });
  return {
    tool: {
      driver: {
        name,
        informationUri,
        rules
      }
    },
    columnKind: 'utf16CodeUnits',
    originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///github/workspace/' } },
    results
  };
}

export function filterResults(
  results: SarifResult[],
  excludeMatchers: readonly RegExp[],
  changedSet: ReadonlySet<string> | null
): { kept: SarifResult[]; dropped: number } {
  if (!excludeMatchers.length && !changedSet) return { kept: results, dropped: 0 };
  const kept: SarifResult[] = [];
  let dropped = 0;
  for (const r of results) {
    const loc = r.locations && r.locations[0] && r.locations[0].physicalLocation;
    const rawUri = (loc && loc.artifactLocation && loc.artifactLocation.uri) || '';
    const rel = normalizeRelPath(rawUri);
    if (excludeMatchers.length && isExcluded(rel, excludeMatchers)) {
      dropped++;
      continue;
    }
    if (changedSet && !changedSet.has(rel)) {
      dropped++;
      continue;
    }
    kept.push(r);
  }
  return { kept, dropped };
}

function normalizeArtifactLocation(uri: string | undefined, workspace: string): SarifArtifactLocation {
  const rel = relativize(uri, workspace);
  if (rel.startsWith('/') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rel)) {
    return { uri: rel };
  }
  return { uri: rel, uriBaseId: '%SRCROOT%' };
}

function normalizeCodeFlows(
  codeFlows: SarifCodeFlow[] | undefined,
  workspace: string
): SarifCodeFlow[] | null {
  if (!Array.isArray(codeFlows) || !codeFlows.length) return null;
  return codeFlows.map((cf) => ({
    ...cf,
    threadFlows: (cf.threadFlows || []).map((tf) => ({
      ...tf,
      locations: (tf.locations || []).map((entry) => {
        const pl = entry && entry.location && entry.location.physicalLocation;
        if (!pl || !pl.artifactLocation) return entry;
        return {
          ...entry,
          location: {
            ...entry.location,
            physicalLocation: {
              ...pl,
              artifactLocation: normalizeArtifactLocation(pl.artifactLocation.uri, workspace)
            }
          }
        };
      })
    }))
  }));
}

export async function generateSarif(options?: GenerateSarifOptions): Promise<GenerateSarifOutput> {
  const opts = options || {};
  const env = opts.env || process.env;
  const workspace = opts.workspace || env.GITHUB_WORKSPACE || process.cwd();
  const tmpDir = opts.tmpDir || '/tmp';
  const inputPath = (name: string): string => path.join(tmpDir, name);

  const excludePatterns = parseExcludePatterns(
    opts.excludePaths !== undefined ? opts.excludePaths : env['INPUT_EXCLUDE-PATHS'] || ''
  );
  const excludeMatchers = compileExcludeMatchers(excludePatterns);

  const changedOnlyRaw =
    opts.changedFilesOnly !== undefined
      ? opts.changedFilesOnly
      : env['INPUT_CHANGED-FILES-ONLY'] || 'false';
  const changedOnlyRequested = String(changedOnlyRaw).trim().toLowerCase() === 'true';

  let changed: ChangedFilesResolution = { active: false, reason: null, files: null, pr: null, source: null };
  if (changedOnlyRequested) {
    if (Array.isArray(opts.changedFiles)) {
      changed = {
        active: true,
        reason: null,
        files: opts.changedFiles.map((f) => normalizeRelPath(f)).filter(Boolean),
        pr: opts.prNumber || null,
        source: 'explicit'
      };
    } else {
      changed = await resolveChangedFiles(workspace, opts.event || readEvent(env), env);
    }
  }
  const changedSet = changed.active && changed.files ? new Set(changed.files) : null;

  const runs: SarifRun[] = [];
  const counts: ScanCounts = { errors: 0, warnings: 0, notes: 0, total: 0, byTool: {} };
  let filteredOut = 0;

  function tally(tool: string, results: SarifResult[]): void {
    const t = { errors: 0, warnings: 0, notes: 0 };
    for (const r of results) {
      if (r.level === 'error') {
        t.errors++;
        counts.errors++;
      } else if (r.level === 'warning') {
        t.warnings++;
        counts.warnings++;
      } else {
        t.notes++;
        counts.notes++;
      }
      counts.total++;
    }
    counts.byTool[tool] = t;
  }

  function addRun(
    name: string,
    informationUri: string,
    rawResults: SarifResult[],
    helpUriFor: (id: string) => string | null
  ): void {
    const filtered = filterResults(rawResults, excludeMatchers, changedSet);
    filteredOut += filtered.dropped;
    runs.push(makeRun(name, informationUri, filtered.kept, helpUriFor));
    tally(name, filtered.kept);
  }

  const sc = readJson<ShellCheckFinding[]>(inputPath('sc.json'));
  if (sc && Array.isArray(sc)) {
    const results = sc.map((f) =>
      makeResult('SC' + f.code, scLevel(f.level), f.message, f.file, f.line, workspace)
    );
    addRun('ShellCheck', 'https://www.shellcheck.net/', results, (id) => 'https://www.shellcheck.net/wiki/' + id);
  }

  const hd = readJson<HadolintFinding[]>(inputPath('hd.json'));
  if (hd && Array.isArray(hd)) {
    const results = hd.map((f) =>
      makeResult(f.code, scLevel(f.level), f.message, f.file, f.line, workspace)
    );
    addRun('Hadolint', 'https://github.com/hadolint/hadolint', results, (id) => {
      if (id.startsWith('DL')) return 'https://github.com/hadolint/hadolint/wiki/' + id;
      if (id.startsWith('SC')) return 'https://www.shellcheck.net/wiki/' + id;
      return null;
    });
  }

  const tv = readJson<TrivyReport>(inputPath('tv.json'));
  if (tv && Array.isArray(tv.Results)) {
    const helpUris: Record<string, string> = {};
    const results: SarifResult[] = [];
    for (const target of tv.Results) {
      // A finding inside a downloaded module has a synthetic Target
      // (<source>/.terraform/modules/...) that is not a repo file. Report it on the
      // innermost module call that is in the repo, the line that pins the module.
      const inRepo = fs.existsSync(path.join(workspace, target.Target));
      for (const m of target.Misconfigurations || []) {
        if (m.Status !== 'FAIL') continue;
        const cause = m.CauseMetadata || {};
        const occurrences = inRepo ? [] : cause.Occurrences || [];
        const call =
          occurrences.find((o) => o.Filename && fs.existsSync(path.join(workspace, o.Filename))) ||
          occurrences[occurrences.length - 1];
        const msg =
          (m.Message || m.Title || m.ID) +
          (m.Severity ? ' [' + m.Severity + ']' : '') +
          (call ? ' (in ' + target.Target + (cause.StartLine ? ' line ' + cause.StartLine : '') + ')' : '') +
          (m.Resolution ? ' Resolution: ' + m.Resolution : '');
        if (m.PrimaryURL) helpUris[m.ID] = m.PrimaryURL;
        const uri = call ? call.Filename : target.Target;
        const line = call ? (call.Location || {}).StartLine : cause.StartLine;
        results.push(makeResult(m.ID, severityLevel(m.Severity), msg, uri, line, workspace));
      }
    }
    addRun(
      'Trivy',
      'https://trivy.dev/',
      results,
      (id) => helpUris[id] || 'https://avd.aquasec.com/misconfig/' + id.toLowerCase()
    );
  }

  const php = readJson<PhpstanReport>(inputPath('php.json'));
  if (php && php.files) {
    const results: SarifResult[] = [];
    for (const file of Object.keys(php.files)) {
      const messages = php.files[file].messages || [];
      for (const m of messages) {
        const ruleId = m.identifier || 'phpstan';
        results.push(makeResult(ruleId, 'error', m.message, file, m.line, workspace));
      }
    }
    if (Array.isArray(php.errors)) {
      for (const msg of php.errors) {
        results.push(makeResult('phpstan.internal', 'warning', msg, 'unknown', 1, workspace));
      }
    }
    addRun('PHPStan', 'https://phpstan.org/', results, () => 'https://phpstan.org/error-identifiers');
  }

  const psalm = readJson<RawPsalmSarif>(inputPath('psalm.sarif'));
  if (psalm && Array.isArray(psalm.runs)) {
    const ruleById: Record<string, SarifRule> = {};
    const helpUris: Record<string, string> = {};
    const results: SarifResult[] = [];
    for (const run of psalm.runs) {
      const driverRules =
        run.tool && run.tool.driver && Array.isArray(run.tool.driver.rules) ? run.tool.driver.rules : [];
      for (const rule of driverRules) {
        if (rule && rule.id) ruleById[rule.id] = rule;
      }
      for (const r of run.results || []) {
        if (Array.isArray(r.suppressions) && r.suppressions.length > 0) continue;
        const ruleMeta: Partial<SarifRule> = (r.ruleId && ruleById[r.ruleId]) || {};
        const ruleName = ruleMeta.name || String(r.ruleId || 'PsalmSecurity');
        const tags =
          ruleMeta.properties && Array.isArray(ruleMeta.properties.tags) ? ruleMeta.properties.tags : [];
        // Psalm 7 runs combined analysis by default; keep only security/taint issues
        // so type-level findings do not duplicate PHPStan or fail without vendor/.
        if (tags.indexOf('security') === -1 && !ruleName.startsWith('Tainted')) continue;
        if (ruleMeta.helpUri) helpUris[ruleName] = ruleMeta.helpUri;
        const loc = r.locations && r.locations[0] && r.locations[0].physicalLocation;
        const uri = (loc && loc.artifactLocation && loc.artifactLocation.uri) || 'unknown';
        const line = loc && loc.region && loc.region.startLine;
        const level: SarifLevel = r.level === 'warning' || r.level === 'note' ? r.level : 'error';
        let msg = (r.message && r.message.text) || ruleName;
        const flows = normalizeCodeFlows(r.codeFlows, workspace);
        const flowLocs =
          flows && flows[0] && flows[0].threadFlows && flows[0].threadFlows[0] && flows[0].threadFlows[0].locations;
        if (Array.isArray(flowLocs) && flowLocs.length > 0) {
          const srcLoc = flowLocs[0] && flowLocs[0].location && flowLocs[0].location.physicalLocation;
          const srcUri = srcLoc && srcLoc.artifactLocation && srcLoc.artifactLocation.uri;
          const srcLine = srcLoc && srcLoc.region && srcLoc.region.startLine;
          const sinkUri = relativize(uri, workspace);
          const sinkLine = Math.max(1, (typeof line === 'number' ? Math.trunc(line) : parseInt(String(line ?? ''), 10)) || 1);
          if (srcUri && srcLine && (srcUri !== sinkUri || srcLine !== sinkLine)) {
            msg += ' (source: ' + srcUri + ':' + srcLine + ')';
          }
        }
        const res = makeResult(ruleName, level, msg, uri, line, workspace);
        if (flows) res.codeFlows = flows;
        results.push(res);
      }
    }
    addRun(
      'Psalm',
      'https://github.com/vimeo/psalm/releases',
      results,
      (id) => helpUris[id] || 'https://psalm.dev/docs/running_psalm/issues/' + id + '/'
    );
  }

  addFingerprints(runs, workspace);

  const sarif: SarifLog = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs
  };
  const changedCount = changed.active && changed.files ? changed.files.length : 0;
  const scanMeta: ScanMeta = {
    changedFilesOnly: changed.active,
    changedFileCount: changedCount,
    changedFilesSource: changed.source,
    prNumber: changed.pr,
    excludePatterns,
    filteredOut
  };

  if (opts.writeFiles !== false) {
    fs.writeFileSync(inputPath('results.sarif'), JSON.stringify(sarif, null, 2));
    fs.writeFileSync(inputPath('counts.json'), JSON.stringify(counts, null, 2));
    fs.writeFileSync(inputPath('scan-meta.json'), JSON.stringify(scanMeta, null, 2));
  }

  const filterNote =
    changed.active || filteredOut > 0
      ? ', filtered out ' +
        filteredOut +
        (changed.active ? ', scoped to ' + changedCount + ' changed file(s) via ' + changed.source : '')
      : '';
  console.log(
    'sarif.js: wrote ' +
      inputPath('results.sarif') +
      ' (' +
      runs.length +
      ' run(s), ' +
      counts.total +
      ' finding(s): ' +
      counts.errors +
      ' error, ' +
      counts.warnings +
      ' warning, ' +
      counts.notes +
      ' note' +
      filterNote +
      ')'
  );

  return { sarif, counts, scanMeta };
}

if (require.main === module) {
  generateSarif().catch((e: unknown) => {
    console.error(e instanceof Error && e.stack ? e.stack : e);
    process.exit(1);
  });
}
