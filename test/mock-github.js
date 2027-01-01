// Minimal mock of the GitHub REST API for local end-to-end verification.
// Records every request to test/out/mock-requests.json and saves the PR
// comment body to test/out/pr-comment.md. Listens on 0.0.0.0:8899 so the
// action container can reach it via host.docker.internal.
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const OUT = process.env.MOCK_OUT_DIR || path.join(__dirname, 'out');
fs.mkdirSync(OUT, { recursive: true });
const PORT = parseInt(process.env.MOCK_GITHUB_PORT || '8899', 10);
const requests = [];
const comments = []; // stateful: lets a second run exercise the PATCH/update path

function loadPrFiles() {
  const filePath = process.env.MOCK_PR_FILES_PATH || path.join(OUT, 'mock-pr-files.json');
  try {
    if (!fs.existsSync(filePath)) return [];
    const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return Array.isArray(data) ? data : [];
  } catch (e) {
    return [];
  }
}

const server = http.createServer((req, res) => {
  let data = '';
  req.on('data', (c) => { data += c; });
  req.on('end', () => {
    let body = null;
    try { body = JSON.parse(data); } catch (e) { body = data || null; }
    requests.push({ method: req.method, url: req.url, body: body });
    fs.writeFileSync(path.join(OUT, 'mock-requests.json'), JSON.stringify(requests, null, 2));
    console.log(`[mock] ${req.method} ${req.url}`);

    res.setHeader('Content-Type', 'application/json');

    const u = new URL(req.url, 'http://127.0.0.1:' + PORT);
    if (req.method === 'GET' && /\/pulls\/\d+\/files$/.test(u.pathname)) {
      const page = Math.max(1, parseInt(u.searchParams.get('page') || '1', 10) || 1);
      const perPage = Math.max(1, parseInt(u.searchParams.get('per_page') || '100', 10) || 100);
      const start = (page - 1) * perPage;
      res.writeHead(200);
      res.end(JSON.stringify(loadPrFiles().slice(start, start + perPage)));
    } else if (req.method === 'GET' && /\/issues\/\d+\/comments/.test(u.pathname)) {
      res.writeHead(200);
      res.end(JSON.stringify(comments));
    } else if (req.method === 'POST' && /\/issues\/\d+\/comments/.test(u.pathname)) {
      const c = { id: 1001 + comments.length, body: body && body.body };
      comments.push(c);
      if (c.body) fs.writeFileSync(path.join(OUT, 'pr-comment.md'), c.body);
      res.writeHead(201);
      res.end(JSON.stringify({ id: c.id, html_url: 'http://mock/comment/' + c.id }));
    } else if (req.method === 'PATCH' && /\/issues\/comments\/(\d+)/.test(u.pathname)) {
      const id = parseInt(u.pathname.match(/\/issues\/comments\/(\d+)/)[1], 10);
      const c = comments.find((x) => x.id === id);
      if (c && body && body.body) {
        c.body = body.body;
        fs.writeFileSync(path.join(OUT, 'pr-comment.md'), c.body);
      }
      res.writeHead(200);
      res.end(JSON.stringify({ id: id }));
    } else if (req.method === 'POST' && /\/code-scanning\/sarifs/.test(u.pathname)) {
      const sarifStatus = parseInt(process.env.MOCK_SARIF_STATUS || '202', 10);
      res.writeHead(sarifStatus);
      res.end(JSON.stringify(sarifStatus === 202
        ? { id: 'mock-sarif-upload-1', url: 'http://mock/sarifs/1' }
        : { message: 'Code scanning is not enabled for this repository.' }));
    } else {
      res.writeHead(404);
      res.end(JSON.stringify({ message: 'mock: not found' }));
    }
  });
});

server.listen(PORT, '0.0.0.0', () => console.log('[mock] GitHub API mock listening on 0.0.0.0:' + PORT));
