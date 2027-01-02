"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.getConfig = getConfig;
exports.request = request;
exports.readEvent = readEvent;
exports.prNumber = prNumber;
exports.fetchPrChangedFiles = fetchPrChangedFiles;
exports.gitChangedFiles = gitChangedFiles;
exports.resolveChangedFiles = resolveChangedFiles;
const node_child_process_1 = require("node:child_process");
const node_fs_1 = __importDefault(require("node:fs"));
const node_http_1 = __importDefault(require("node:http"));
const node_https_1 = __importDefault(require("node:https"));
const filters_1 = require("./filters");
// GitHub REST API caps PR files at 3,000 (30 * 100).
const MAX_PR_FILE_PAGES = 30;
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
    return new Promise((resolve) => {
        let u;
        try {
            u = new URL(url);
        }
        catch (e) {
            resolve({ status: 0, body: null, raw: String(e), headers: {} });
            return;
        }
        const mod = u.protocol === 'http:' ? node_http_1.default : node_https_1.default;
        const headers = {
            'User-Agent': 'ghas-free-pack',
            Accept: 'application/vnd.github+json',
            Authorization: 'Bearer ' + cfg.token
        };
        if (extraHeaders) {
            for (const k of Object.keys(extraHeaders)) {
                headers[k] = extraHeaders[k];
            }
        }
        let payload = null;
        if (body !== undefined && body !== null) {
            payload = Buffer.from(JSON.stringify(body));
            headers['Content-Type'] = 'application/json';
            headers['Content-Length'] = payload.length;
        }
        const req = mod.request({
            hostname: u.hostname,
            port: u.port || undefined,
            path: u.pathname + u.search,
            method,
            headers
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => {
                chunks.push(typeof c === 'string' ? Buffer.from(c) : c);
            });
            res.on('end', () => {
                const data = Buffer.concat(chunks).toString('utf8');
                let parsed = null;
                try {
                    parsed = JSON.parse(data);
                }
                catch {
                    // Non-JSON response body.
                }
                resolve({ status: res.statusCode ?? 0, body: parsed, raw: data, headers: res.headers });
            });
        });
        req.on('error', (e) => {
            resolve({ status: 0, body: null, raw: String(e), headers: {} });
        });
        if (payload)
            req.write(payload);
        req.end();
    });
}
function readEvent(env) {
    const e = env || process.env;
    const p = e.GITHUB_EVENT_PATH;
    if (!p || !node_fs_1.default.existsSync(p))
        return null;
    try {
        return JSON.parse(node_fs_1.default.readFileSync(p, 'utf8'));
    }
    catch {
        return null;
    }
}
function prNumber(event) {
    if (!event)
        return null;
    if (event.pull_request && event.pull_request.number)
        return event.pull_request.number;
    if (event.issue && event.issue.number && event.issue.pull_request)
        return event.issue.number;
    return null;
}
async function fetchPrChangedFiles(pr, env) {
    const cfg = getConfig(env);
    if (!cfg.token || !cfg.repo || !pr)
        return null;
    const files = [];
    const seen = new Set();
    for (let page = 1; page <= MAX_PR_FILE_PAGES; page++) {
        const url = cfg.api + '/repos/' + cfg.repo + '/pulls/' + pr + '/files?per_page=100&page=' + page;
        const res = await request('GET', url, null, null, env);
        if (res.status !== 200 || !Array.isArray(res.body)) {
            console.log('::warning::could not fetch PR #' +
                pr +
                ' changed files from GitHub API (HTTP ' +
                res.status +
                '), trying git diff fallback');
            return null;
        }
        for (const item of res.body) {
            if (!item || !item.filename || item.status === 'removed')
                continue;
            const rel = (0, filters_1.normalizeRelPath)(item.filename);
            if (rel && !seen.has(rel)) {
                seen.add(rel);
                files.push(rel);
            }
        }
        if (res.body.length < 100)
            return files;
    }
    console.log('::warning::PR #' + pr + ' hit the 3000-file GitHub API cap; falling back to full-repo scan');
    return 'capped';
}
function gitChangedFiles(workspace, event, env) {
    const e = env || process.env;
    const baseRef = e.GITHUB_BASE_REF ||
        (event && event.pull_request && event.pull_request.base && event.pull_request.base.ref) ||
        '';
    const baseSha = (event && event.pull_request && event.pull_request.base && event.pull_request.base.sha) || '';
    const candidates = [];
    if (baseSha && !baseSha.startsWith('-'))
        candidates.push(baseSha);
    if (baseRef && !baseRef.startsWith('-')) {
        candidates.push('origin/' + baseRef);
        candidates.push(baseRef);
    }
    const gitBase = ['-c', 'safe.directory=*'];
    let resolved = null;
    for (const candidate of candidates) {
        try {
            (0, node_child_process_1.execFileSync)('git', gitBase.concat(['rev-parse', '--verify', '--quiet', candidate + '^{commit}']), {
                cwd: workspace,
                stdio: ['ignore', 'pipe', 'ignore']
            });
            resolved = candidate;
            break;
        }
        catch {
            // Try next candidate ref.
        }
    }
    if (!resolved)
        return null;
    try {
        const out = (0, node_child_process_1.execFileSync)('git', gitBase.concat(['diff', '--name-only', '-z', '--diff-filter=ACMR', resolved + '...HEAD', '--']), {
            cwd: workspace,
            encoding: 'utf8',
            maxBuffer: 16 * 1024 * 1024,
            stdio: ['ignore', 'pipe', 'pipe']
        });
        const seen = new Set();
        const files = [];
        for (const entry of out.split('\0')) {
            if (!entry)
                continue;
            const rel = (0, filters_1.normalizeRelPath)(entry);
            if (rel && !seen.has(rel)) {
                seen.add(rel);
                files.push(rel);
            }
        }
        return files;
    }
    catch {
        return null;
    }
}
async function resolveChangedFiles(workspace, event, env) {
    const e = env || process.env;
    const pr = prNumber(event);
    if (!pr) {
        const evName = e.GITHUB_EVENT_NAME || 'non-PR';
        console.log('::notice::changed-files-only is enabled, but event "' +
            evName +
            '" is not a pull_request; falling back to full-repo scan.');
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
    console.log('::warning::changed-files-only could not resolve changed files for PR #' + pr + '; falling back to full-repo scan.');
    return { active: false, reason: 'unresolved', files: null, pr, source: null };
}
