import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { normalizeRelPath } from './filters';
import type {
  ChangedFilesResolution,
  GitHubConfig,
  GitHubEvent,
  HttpResponse
} from './types';

// GitHub REST API caps PR files at 3,000 (30 * 100).
const MAX_PR_FILE_PAGES = 30;

interface PrFileEntry {
  filename?: string;
  status?: string;
}

export function getConfig(env?: NodeJS.ProcessEnv): GitHubConfig {
  const e = env || process.env;
  return {
    token: e['INPUT_GITHUB-TOKEN'] || e.GITHUB_TOKEN || '',
    api: (e.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, ''),
    repo: e.GITHUB_REPOSITORY || ''
  };
}

export function request<T = unknown>(
  method: string,
  url: string,
  body?: unknown,
  extraHeaders?: Record<string, string | number> | null,
  env?: NodeJS.ProcessEnv
): Promise<HttpResponse<T>> {
  const cfg = getConfig(env);
  return new Promise((resolve) => {
    let u: URL;
    try {
      u = new URL(url);
    } catch (e) {
      resolve({ status: 0, body: null, raw: String(e), headers: {} });
      return;
    }
    const mod = u.protocol === 'http:' ? http : https;
    const headers: Record<string, string | number> = {
      'User-Agent': 'ghas-free-pack',
      Accept: 'application/vnd.github+json',
      Authorization: 'Bearer ' + cfg.token
    };
    if (extraHeaders) {
      for (const k of Object.keys(extraHeaders)) {
        headers[k] = extraHeaders[k];
      }
    }
    let payload: Buffer | null = null;
    if (body !== undefined && body !== null) {
      payload = Buffer.from(JSON.stringify(body));
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = payload.length;
    }
    const req = mod.request(
      {
        hostname: u.hostname,
        port: u.port || undefined,
        path: u.pathname + u.search,
        method,
        headers
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer | string) => {
          chunks.push(typeof c === 'string' ? Buffer.from(c) : c);
        });
        res.on('end', () => {
          const data = Buffer.concat(chunks).toString('utf8');
          let parsed: T | null = null;
          try {
            parsed = JSON.parse(data) as T;
          } catch {
            // Non-JSON response body.
          }
          resolve({ status: res.statusCode ?? 0, body: parsed, raw: data, headers: res.headers });
        });
      }
    );
    req.on('error', (e: Error) => {
      resolve({ status: 0, body: null, raw: String(e), headers: {} });
    });
    if (payload) req.write(payload);
    req.end();
  });
}

export function readEvent(env?: NodeJS.ProcessEnv): GitHubEvent | null {
  const e = env || process.env;
  const p = e.GITHUB_EVENT_PATH;
  if (!p || !fs.existsSync(p)) return null;
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8')) as GitHubEvent;
  } catch {
    return null;
  }
}

export function prNumber(event: GitHubEvent | null | undefined): number | null {
  if (!event) return null;
  if (event.pull_request && event.pull_request.number) return event.pull_request.number;
  if (event.issue && event.issue.number && event.issue.pull_request) return event.issue.number;
  return null;
}

export async function fetchPrChangedFiles(
  pr: number | null | undefined,
  env?: NodeJS.ProcessEnv
): Promise<string[] | 'capped' | null> {
  const cfg = getConfig(env);
  if (!cfg.token || !cfg.repo || !pr) return null;
  const files: string[] = [];
  const seen = new Set<string>();
  for (let page = 1; page <= MAX_PR_FILE_PAGES; page++) {
    const url = cfg.api + '/repos/' + cfg.repo + '/pulls/' + pr + '/files?per_page=100&page=' + page;
    const res = await request<PrFileEntry[]>('GET', url, null, null, env);
    if (res.status !== 200 || !Array.isArray(res.body)) {
      console.log(
        '::warning::could not fetch PR #' +
          pr +
          ' changed files from GitHub API (HTTP ' +
          res.status +
          '), trying git diff fallback'
      );
      return null;
    }
    for (const item of res.body) {
      if (!item || !item.filename || item.status === 'removed') continue;
      const rel = normalizeRelPath(item.filename);
      if (rel && !seen.has(rel)) {
        seen.add(rel);
        files.push(rel);
      }
    }
    if (res.body.length < 100) return files;
  }
  console.log('::warning::PR #' + pr + ' hit the 3000-file GitHub API cap; falling back to full-repo scan');
  return 'capped';
}

export function gitChangedFiles(
  workspace: string,
  event: GitHubEvent | null | undefined,
  env?: NodeJS.ProcessEnv
): string[] | null {
  const e = env || process.env;
  const baseRef =
    e.GITHUB_BASE_REF ||
    (event && event.pull_request && event.pull_request.base && event.pull_request.base.ref) ||
    '';
  const baseSha = (event && event.pull_request && event.pull_request.base && event.pull_request.base.sha) || '';
  const candidates: string[] = [];
  if (baseSha && !baseSha.startsWith('-')) candidates.push(baseSha);
  if (baseRef && !baseRef.startsWith('-')) {
    candidates.push('origin/' + baseRef);
    candidates.push(baseRef);
  }
  const gitBase = ['-c', 'safe.directory=*'];
  let resolved: string | null = null;
  for (const candidate of candidates) {
    try {
      execFileSync('git', gitBase.concat(['rev-parse', '--verify', '--quiet', candidate + '^{commit}']), {
        cwd: workspace,
        stdio: ['ignore', 'pipe', 'ignore']
      });
      resolved = candidate;
      break;
    } catch {
      // Try next candidate ref.
    }
  }
  if (!resolved) return null;
  try {
    const out = execFileSync(
      'git',
      gitBase.concat(['diff', '--name-only', '-z', '--diff-filter=ACMR', resolved + '...HEAD', '--']),
      {
        cwd: workspace,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe']
      }
    );
    const seen = new Set<string>();
    const files: string[] = [];
    for (const entry of out.split('\0')) {
      if (!entry) continue;
      const rel = normalizeRelPath(entry);
      if (rel && !seen.has(rel)) {
        seen.add(rel);
        files.push(rel);
      }
    }
    return files;
  } catch {
    return null;
  }
}

export async function resolveChangedFiles(
  workspace: string,
  event: GitHubEvent | null | undefined,
  env?: NodeJS.ProcessEnv
): Promise<ChangedFilesResolution> {
  const e = env || process.env;
  const pr = prNumber(event);
  if (!pr) {
    const evName = e.GITHUB_EVENT_NAME || 'non-PR';
    console.log(
      '::notice::changed-files-only is enabled, but event "' +
        evName +
        '" is not a pull_request; falling back to full-repo scan.'
    );
    return { active: false, reason: 'non-pr', files: null, pr: null, source: null };
  }
  const apiFiles = await fetchPrChangedFiles(pr, env);
  if (apiFiles === 'capped') {
    return { active: false, reason: 'api-cap', files: null, pr, source: null };
  }
  if (Array.isArray(apiFiles)) {
    return { active: true, reason: null, files: apiFiles, pr, source: 'api' };
  }
  const diffFiles = gitChangedFiles(workspace, event, env);
  if (Array.isArray(diffFiles)) {
    return { active: true, reason: null, files: diffFiles, pr, source: 'git' };
  }
  console.log(
    '::warning::changed-files-only could not resolve changed files for PR #' + pr + '; falling back to full-repo scan.'
  );
  return { active: false, reason: 'unresolved', files: null, pr, source: null };
}
