// filters.js: shared repo-relative path normalization, exclude-paths glob
// matching, and extensionless POSIX/Bash shebang detection.
// Runs on the image's apt nodejs (Node 22 on Ubuntu 26.04) with zero deps.
'use strict';

const fs = require('fs');

const MAX_SHEBANG_BYTES = 2 * 1024 * 1024;
const SHEBANG_PROBE_BYTES = 512;
const SHEBANG_RE = /^#!\s*(?:\/usr\/bin\/env\s+(?:-S\s+)?)?(?:\/(?:usr\/(?:local\/)?)?bin\/)?(?:ba|da|k|a)?sh(?:\s|$)/;
const NON_SHELL_NAME_RE = /(?:^|\/)(?:Dockerfile(?:\..*)?|.*\.(?:sh|bash|php|tf|tofu|Dockerfile|dockerfile))$/;

function stripWorkspacePrefix(p, workspace) {
  if (!p) return '';
  let out = String(p).replace(/\\/g, '/');
  if (workspace) {
    const ws = String(workspace).replace(/\\/g, '/').replace(/\/+$/, '');
    if (out.indexOf(ws + '/') === 0) out = out.slice(ws.length + 1);
  }
  while (out.indexOf('./') === 0) out = out.slice(2);
  return out;
}

function normalizeRelPath(p, workspace) {
  return stripWorkspacePrefix(p, workspace).replace(/^\/+/, '');
}

function parseExcludePatterns(raw) {
  if (!raw) return [];
  return String(raw)
    .split(/[,\r\n]+/)
    .map(function (entry) { return normalizeRelPath(entry.trim()); })
    .filter(Boolean)
    .map(function (entry) { return entry.endsWith('/') ? entry + '**' : entry; });
}

function globToRegExp(pattern) {
  let re = '^';
  let i = 0;
  while (i < pattern.length) {
    if (pattern.startsWith('**/', i)) {
      re += '(?:.*/)?';
      i += 3;
    } else if (pattern.startsWith('/**', i) && i + 3 === pattern.length) {
      re += '/.*';
      i += 3;
    } else if (pattern.startsWith('**', i)) {
      re += '.*';
      i += 2;
    } else if (pattern[i] === '*') {
      re += '[^/]*';
      i++;
    } else if (pattern[i] === '?') {
      re += '[^/]';
      i++;
    } else {
      re += pattern[i].replace(/[.+^${}()|[\]\\]/g, '\\$&');
      i++;
    }
  }
  re += '$';
  return new RegExp(re);
}

function compileExcludeMatchers(raw) {
  const patterns = Array.isArray(raw) ? raw : parseExcludePatterns(raw);
  return patterns.map(globToRegExp);
}

function isExcluded(relPath, matchers) {
  if (!matchers || !matchers.length) return false;
  const rel = normalizeRelPath(relPath);
  if (!rel) return false;
  return matchers.some(function (re) { return re.test(rel); });
}

function isShellShebangBuffer(buf) {
  if (!buf || buf.length < 4) return false;
  if (buf[0] !== 0x23 || buf[1] !== 0x21) return false;
  if (buf.indexOf(0) !== -1) return false;
  const nl = buf.indexOf(0x0a);
  const firstLine = (nl === -1 ? buf : buf.subarray(0, nl)).toString('utf8').replace(/\r$/, '');
  return SHEBANG_RE.test(firstLine);
}

function isShellShebangFile(filePath) {
  const rel = normalizeRelPath(filePath);
  if (!rel || NON_SHELL_NAME_RE.test(rel)) return false;
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (e) {
    return false;
  }
  if (!stat.isFile() || stat.size === 0 || stat.size > MAX_SHEBANG_BYTES) return false;
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(Math.min(stat.size, SHEBANG_PROBE_BYTES));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    return isShellShebangBuffer(buf.subarray(0, n));
  } catch (e) {
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch (e) { /* best effort */ }
    }
  }
}

function readNulPaths(stdinBuf) {
  if (!stdinBuf || !stdinBuf.length) return [];
  return stdinBuf.toString('utf8').split('\0').filter(Boolean);
}

function runCli(args) {
  const mode = args[0];
  const rawExclude = process.env['INPUT_EXCLUDE-PATHS'] || '';
  const matchers = compileExcludeMatchers(rawExclude);
  const paths = readNulPaths(fs.readFileSync(0));
  const out = [];
  for (let i = 0; i < paths.length; i++) {
    const p = paths[i];
    if (matchers.length && isExcluded(p, matchers)) continue;
    if (mode === '--filter-shebang' && !isShellShebangFile(p)) continue;
    if (mode === '--filter-exclude' || mode === '--filter-shebang') out.push(p);
  }
  if (mode !== '--filter-exclude' && mode !== '--filter-shebang') {
    throw new Error('Unknown mode: ' + mode);
  }
  if (out.length) process.stdout.write(out.join('\0') + '\0');
}

if (require.main === module) {
  runCli(process.argv.slice(2));
}

module.exports = {
  MAX_SHEBANG_BYTES: MAX_SHEBANG_BYTES,
  stripWorkspacePrefix: stripWorkspacePrefix,
  normalizeRelPath: normalizeRelPath,
  parseExcludePatterns: parseExcludePatterns,
  globToRegExp: globToRegExp,
  compileExcludeMatchers: compileExcludeMatchers,
  isExcluded: isExcluded,
  isShellShebangBuffer: isShellShebangBuffer,
  isShellShebangFile: isShellShebangFile
};
