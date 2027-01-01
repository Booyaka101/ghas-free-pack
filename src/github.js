// github.js: shared GitHub REST helper, event parser, and PR changed-files
// resolver (with offline git diff fallback).
'use strict';

const fs = require('fs');
const http = require('http');
const https = require('https');
const urlmod = require('url');
const { execFileSync } = require('child_process');
const { normalizeRelPath } = require('./filters');

const MAX_PR_FILE_PAGES = 30; // GitHub REST API caps PR files at 3,000 (30 * 100).

function getConfig(env) {
  const e = env || process.env;
  return {
    token: e['INPUT_GITHUB-TOKEN'] || e.GITHUB_TOKEN || '',
    api: (e.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, ''),
    repo: e.GITHUB_REPOSITORY || ''
  };
}

function request(method, url, body, extraHeaders, env) {
  const cfg = getConfig(env);
  return new Promise(function (resolve) {
    const u = urlmod.parse(url);
    const mod = u.protocol === 'http:' ? http : https;
    const headers = {
      'User-Agent': 'ghas-free-pack',
      'Accept': 'application/vnd.github+json',
      'Authorization': 'Bearer ' + cfg.token
    };
    if (extraHeaders) Object.keys(extraHeaders).forEach(function (k) { headers[k] = extraHeaders[k]; });
    let payload = null;
    if (body !== undefined && body !== null) {
      payload = Buffer.from(JSON.stringify(body));
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = payload.length;
    }
    const req = mod.request({
      hostname: u.hostname, port: u.port, path: u.path, method: method, headers: headers
    }, function (res) {
      let data = '';
      res.on('data', function (c) { data += c; });
      res.on('end', function () {
        let parsed = null;
        try { parsed = JSON.parse(data); } catch (e) { /* non-JSON body */ }
        resolve({ status: res.statusCode, body: parsed, raw: data, headers: res.headers });
      });
    });
    req.on('error', function (e) { resolve({ status: 0, body: null, raw: String(e), headers: {} }); });
    if (payload) req.write(payload);
    req.end();
  });
}

function readEvent(env) {
  const e = env || process.env;
  const p = e.GITHUB_EVENT_PATH;
  if (!p || !fs.existsSync(p)) return null;
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch (err) { return null; }
}

function prNumber(event) {
  if (!event) return null;
  if (event.pull_request && event.pull_request.number) return event.pull_request.number;
  if (event.issue && event.issue.number && event.issue.pull_request) return event.issue.number;
  return null;
}

async function fetchPrChangedFiles(pr, env) {
  const cfg = getConfig(env);
  if (!cfg.token || !cfg.repo || !pr) return null;
  const files = [];
  const seen = new Set();
  for (let page = 1; page <= MAX_PR_FILE_PAGES; page++) {
    const url = cfg.api + '/repos/' + cfg.repo + '/pulls/' + pr + '/files?per_page=100&page=' + page;
    const res = await request('GET', url, null, null, env);
    if (res.status !== 200 || !Array.isArray(res.body)) {
      console.log('::warning::could not fetch PR #' + pr + ' changed files from GitHub API (HTTP ' + res.status + '), trying git diff fallback');
      return null;
    }
    res.body.forEach(function (item) {
      if (!item || !item.filename || item.status === 'removed') return;
      const rel = normalizeRelPath(item.filename);
      if (rel && !seen.has(rel)) {
        seen.add(rel);
        files.push(rel);
      }
    });
    if (res.body.length < 100) return files;
  }
  console.log('::warning::PR #' + pr + ' hit the 3000-file GitHub API cap; falling back to full-repo scan');
  return 'capped';
}

function gitChangedFiles(workspace, event, env) {
  const e = env || process.env;
  const baseRef = e.GITHUB_BASE_REF ||
    (event && event.pull_request && event.pull_request.base && event.pull_request.base.ref) || '';
  const baseSha = (event && event.pull_request && event.pull_request.base && event.pull_request.base.sha) || '';
  const candidates = [];
  if (baseSha) candidates.push(baseSha);
  if (baseRef) {
    candidates.push('origin/' + baseRef);
    candidates.push(baseRef);
  }
  const gitBase = ['-c', 'safe.directory=*'];
  let resolved = null;
  for (let i = 0; i < candidates.length; i++) {
    try {
      execFileSync('git', gitBase.concat(['rev-parse', '--verify', '--quiet', candidates[i] + '^{commit}']), {
        cwd: workspace,
        stdio: ['ignore', 'pipe', 'ignore']
      });
      resolved = candidates[i];
      break;
    } catch (err) { /* try next ref */ }
  }
  if (!resolved) return null;
  try {
    const out = execFileSync('git', gitBase.concat(['diff', '--name-only', '-z', '--diff-filter=ACMR', resolved + '...HEAD']), {
      cwd: workspace,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const seen = new Set();
    const files = [];
    out.split('\0').forEach(function (entry) {
      if (!entry) return;
      const rel = normalizeRelPath(entry);
      if (rel && !seen.has(rel)) {
        seen.add(rel);
        files.push(rel);
      }
    });
    return files;
  } catch (err) {
    return null;
  }
}

async function resolveChangedFiles(workspace, event, env) {
  const e = env || process.env;
  const pr = prNumber(event);
  if (!pr) {
    const evName = e.GITHUB_EVENT_NAME || 'non-PR';
    console.log('::notice::changed-files-only is enabled, but event "' + evName + '" is not a pull_request; falling back to full-repo scan.');
    return { active: false, reason: 'non-pr', files: null, pr: null, source: null };
  }
  const apiFiles = await fetchPrChangedFiles(pr, env);
  if (apiFiles === 'capped') {
    return { active: false, reason: 'api-cap', files: null, pr: pr, source: null };
  }
  if (Array.isArray(apiFiles)) {
    return { active: true, reason: null, files: apiFiles, pr: pr, source: 'api' };
  }
  const diffFiles = gitChangedFiles(workspace, event, env);
  if (Array.isArray(diffFiles)) {
    return { active: true, reason: null, files: diffFiles, pr: pr, source: 'git' };
  }
  console.log('::warning::changed-files-only could not resolve changed files for PR #' + pr + '; falling back to full-repo scan.');
  return { active: false, reason: 'unresolved', files: null, pr: pr, source: null };
}

module.exports = {
  getConfig: getConfig,
  request: request,
  readEvent: readEvent,
  prNumber: prNumber,
  fetchPrChangedFiles: fetchPrChangedFiles,
  gitChangedFiles: gitChangedFiles,
  resolveChangedFiles: resolveChangedFiles
};
