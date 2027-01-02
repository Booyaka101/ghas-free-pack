import fs from 'node:fs';
import zlib from 'node:zlib';
import { parsePositiveLine } from './filters';
import { getConfig, prNumber, readEvent, request } from './github';
import type { GitHubEvent, SarifLevel, SarifLog, ScanMeta } from './types';

const MARKER = '<!-- ghas-free-pack -->';
const EMOJI: Record<SarifLevel, string> = {
  error: '\u{1F534}',
  warning: '\u{1F7E0}',
  note: '\u{1F535}'
};
const MAX_ROWS_PER_TOOL = 30;
// GitHub Actions caps workflow-command annotations at 10 errors and 10 warnings per step (50 per job).
const MAX_ANNOTATIONS_PER_LEVEL = 10;

interface AnnotationEntry {
  level: 'error' | 'warning';
  tool: string;
  ruleId: string;
  uri: string;
  line: number;
  message: string;
}

interface ExistingComment {
  id: number;
  body?: string;
}

export function mdEscape(s: unknown): string {
  return String(s)
    .replace(/\r\n|\r|\n/g, ' ')
    .slice(0, 300)
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|');
}

export function escapeData(s: unknown): string {
  return String(s == null ? '' : s)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeProperty(s: unknown): string {
  return escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function buildAnnotationLines(sarif: SarifLog): string[] {
  const errors: AnnotationEntry[] = [];
  const warnings: AnnotationEntry[] = [];
  for (const run of sarif.runs || []) {
    const tool = run.tool && run.tool.driver ? run.tool.driver.name : 'Scanner';
    for (const r of run.results || []) {
      if (r.level !== 'error' && r.level !== 'warning') continue;
      const loc = r.locations && r.locations[0] && r.locations[0].physicalLocation;
      const uri = (loc && loc.artifactLocation && loc.artifactLocation.uri) || 'unknown';
      const rawLine = loc && loc.region && loc.region.startLine;
      const line = parsePositiveLine(rawLine);
      const entry: AnnotationEntry = {
        level: r.level,
        tool,
        ruleId: r.ruleId,
        uri,
        line,
        message: (r.message && r.message.text) || r.ruleId
      };
      if (r.level === 'error') errors.push(entry);
      else warnings.push(entry);
    }
  }

  const emitted = errors
    .slice(0, MAX_ANNOTATIONS_PER_LEVEL)
    .concat(warnings.slice(0, MAX_ANNOTATIONS_PER_LEVEL))
    .map((entry) => {
      const props: string[] = [];
      if (entry.uri && entry.uri !== 'unknown') {
        props.push('file=' + escapeProperty(entry.uri));
        props.push('line=' + entry.line);
      }
      props.push('title=' + escapeProperty(entry.tool + ' ' + entry.ruleId));
      return '::' + entry.level + ' ' + props.join(',') + '::' + escapeData(entry.message);
    });

  const omittedErrors = Math.max(0, errors.length - MAX_ANNOTATIONS_PER_LEVEL);
  const omittedWarnings = Math.max(0, warnings.length - MAX_ANNOTATIONS_PER_LEVEL);
  if (omittedErrors > 0 || omittedWarnings > 0) {
    const omitted: string[] = [];
    if (omittedErrors > 0) omitted.push(omittedErrors + ' error(s)');
    if (omittedWarnings > 0) omitted.push(omittedWarnings + ' warning(s)');
    emitted.push(
      '::notice::Annotations capped at ' +
        MAX_ANNOTATIONS_PER_LEVEL +
        ' error(s) and ' +
        MAX_ANNOTATIONS_PER_LEVEL +
        ' warning(s) per step; ' +
        omitted.join(' and ') +
        ' omitted (see PR comment or job summary).'
    );
  }
  return emitted;
}

function readScanMeta(filePath: string): ScanMeta | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as ScanMeta;
  } catch {
    return null;
  }
}

export function buildMarkdown(sarif: SarifLog, meta?: Partial<ScanMeta> | null): string {
  const lines = [MARKER, '## \u{1F6E1}\uFE0F ghas-free-pack security scan', ''];
  if (meta && meta.changedFilesOnly && meta.prNumber) {
    lines.push('Scoped to ' + meta.changedFileCount + ' changed file(s) in PR #' + meta.prNumber + '.');
    lines.push('');
  }
  const totals: Record<SarifLevel | 'all', number> = { error: 0, warning: 0, note: 0, all: 0 };

  for (const run of sarif.runs) {
    for (const r of run.results) {
      totals[r.level] = (totals[r.level] || 0) + 1;
      totals.all++;
    }
  }

  if (totals.all === 0) {
    lines.push(
      meta && meta.changedFilesOnly
        ? '\u2705 **No issues found** in changed Shell/Bash, Dockerfile, Terraform/OpenTofu or PHP files.'
        : '\u2705 **No issues found** in Shell/Bash, Dockerfile, Terraform or PHP files.'
    );
  } else {
    lines.push(
      '**' +
        totals.all +
        ' finding(s):** ' +
        EMOJI.error +
        ' ' +
        totals.error +
        ' error(s) \u00B7 ' +
        EMOJI.warning +
        ' ' +
        totals.warning +
        ' warning(s) \u00B7 ' +
        EMOJI.note +
        ' ' +
        totals.note +
        ' note(s)'
    );
    lines.push('');

    for (const run of sarif.runs) {
      const tool = run.tool.driver.name;
      const results = run.results;
      if (!results.length) {
        lines.push('### ' + tool + ': \u2705 clean');
        lines.push('');
        continue;
      }
      const helpUris: Record<string, string> = {};
      for (const rule of run.tool.driver.rules || []) {
        if (rule.helpUri) helpUris[rule.id] = rule.helpUri;
      }
      lines.push('### ' + tool + ': ' + results.length + ' finding(s)');
      lines.push('');
      lines.push('| | Rule | File | Line | Message |');
      lines.push('|---|------|------|-----:|---------|');
      for (const r of results.slice(0, MAX_ROWS_PER_TOOL)) {
        const loc = r.locations?.[0]?.physicalLocation;
        const uri = loc?.artifactLocation?.uri || 'unknown';
        const startLine = loc?.region?.startLine ?? 1;
        const rule = helpUris[r.ruleId] ? '[' + r.ruleId + '](' + helpUris[r.ruleId] + ')' : r.ruleId;
        lines.push(
          '| ' +
            (EMOJI[r.level] || EMOJI.note) +
            ' | ' +
            rule +
            ' | `' +
            mdEscape(uri) +
            '` | ' +
            startLine +
            ' | ' +
            mdEscape(r.message.text) +
            ' |'
        );
      }
      if (results.length > MAX_ROWS_PER_TOOL) {
        lines.push('');
        lines.push('_\u2026and ' + (results.length - MAX_ROWS_PER_TOOL) + ' more ' + tool + ' finding(s)._');
      }
      lines.push('');
    }
  }

  lines.push('---');
  lines.push(
    '_Free scanning for **Shell/Bash, Dockerfiles, Terraform HCL and PHP**, the file types GitHub\u2019s' +
      ' AI security detections only cover with paid Advanced Security \u00B7' +
      ' powered by ShellCheck, Hadolint, Trivy, Psalm and PHPStan._'
  );
  return lines.join('\n');
}

async function postOrUpdateComment(markdown: string, pr: number): Promise<void> {
  const cfg = getConfig();
  const base = cfg.api + '/repos/' + cfg.repo + '/issues/' + pr + '/comments';
  const existing = await request<ExistingComment[]>('GET', base + '?per_page=100');
  let commentId: number | null = null;
  if (existing.status === 200 && Array.isArray(existing.body)) {
    for (const c of existing.body) {
      if (c.body && c.body.indexOf(MARKER) !== -1) commentId = c.id;
    }
  }
  if (commentId) {
    const res = await request('PATCH', cfg.api + '/repos/' + cfg.repo + '/issues/comments/' + commentId, {
      body: markdown
    });
    console.log(
      res.status >= 200 && res.status < 300
        ? 'comment.js: updated existing PR comment ' + commentId
        : '::warning::failed to update PR comment (HTTP ' + res.status + '): ' + res.raw.slice(0, 200)
    );
  } else {
    const res = await request('POST', base, { body: markdown });
    console.log(
      res.status >= 200 && res.status < 300
        ? 'comment.js: posted PR comment to #' + pr
        : '::warning::failed to post PR comment (HTTP ' + res.status + '): ' + res.raw.slice(0, 200)
    );
  }
}

async function uploadSarif(sarifRaw: string, event: GitHubEvent | null, annotationsEnabled: boolean): Promise<void> {
  const cfg = getConfig();
  let sha = process.env.GITHUB_SHA || '';
  let ref = process.env.GITHUB_REF || '';
  if (event?.pull_request?.head && event.pull_request.number) {
    sha = event.pull_request.head.sha || sha;
    ref = 'refs/pull/' + event.pull_request.number + '/head';
  }
  if (!sha || !ref) {
    console.log('comment.js: no commit sha/ref available, skipping SARIF upload');
    return;
  }
  const res = await request('POST', cfg.api + '/repos/' + cfg.repo + '/code-scanning/sarifs', {
    commit_sha: sha,
    ref,
    sarif: zlib.gzipSync(Buffer.from(sarifRaw)).toString('base64'),
    tool_name: 'ghas-free-pack'
  });
  if (res.status === 202) {
    console.log('comment.js: SARIF uploaded to code scanning (visible under Security > Code scanning)');
  } else if (res.status === 403) {
    const fallback = annotationsEnabled
      ? 'Inline workflow annotations and the PR comment above still report findings.'
      : 'The PR comment above still has all findings.';
    console.log(
      'comment.js: SARIF upload not permitted (HTTP 403). Code scanning upload needs a public repo ' +
        'or GHAS, and the workflow needs `security-events: write` permission. ' +
        fallback
    );
  } else {
    console.log('comment.js: SARIF upload skipped (HTTP ' + res.status + '): ' + String(res.raw).slice(0, 200));
  }
}

async function main(): Promise<void> {
  if (!fs.existsSync('/tmp/results.sarif')) {
    console.log('comment.js: no /tmp/results.sarif, nothing to report');
    return;
  }
  const sarifRaw = fs.readFileSync('/tmp/results.sarif', 'utf8');
  const sarif = JSON.parse(sarifRaw) as SarifLog;
  const meta = readScanMeta('/tmp/scan-meta.json');
  const markdown = buildMarkdown(sarif, meta);

  const emitRaw = process.env['INPUT_EMIT-ANNOTATIONS'];
  const annotationsEnabled =
    emitRaw === undefined || emitRaw === '' || String(emitRaw).trim().toLowerCase() !== 'false';
  if (annotationsEnabled) {
    for (const line of buildAnnotationLines(sarif)) {
      console.log(line);
    }
  }

  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown.replace(MARKER, '') + '\n');
      console.log('comment.js: wrote job step summary');
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      console.log('::warning::could not write step summary: ' + msg);
    }
  }

  const cfg = getConfig();
  if (!cfg.token || !cfg.repo) {
    console.log('comment.js: no GITHUB_TOKEN/GITHUB_REPOSITORY, skipping PR comment and SARIF upload');
    return;
  }

  const event = readEvent();
  const pr = prNumber(event);
  if (pr) {
    await postOrUpdateComment(markdown, pr);
  } else {
    console.log('comment.js: not a pull_request event, skipping PR comment');
  }

  await uploadSarif(sarifRaw, event, annotationsEnabled);
}

if (require.main === module) {
  main().catch((e: unknown) => {
    console.log('::warning::comment.js failed: ' + (e instanceof Error && e.stack ? e.stack : String(e)));
    process.exitCode = 0; // Reporting problems must not fail the scan itself.
  });
}
