import fs from 'node:fs';

export const MAX_SHEBANG_BYTES = 2 * 1024 * 1024;
const SHEBANG_PROBE_BYTES = 512;
const SHEBANG_RE = /^#!\s*(?:\/usr\/bin\/env\s+(?:-S\s+)?)?(?:\/(?:usr\/(?:local\/)?)?bin\/)?(?:ba|da|k|a)?sh(?:\s|$)/;
const NON_SHELL_NAME_RE = /(?:^|\/)(?:Dockerfile(?:\..*)?|.*\.(?:sh|bash|php|tf|tofu|Dockerfile|dockerfile))$/;

export function stripWorkspacePrefix(p: string | null | undefined, workspace?: string): string {
  if (!p) return '';
  let out = String(p).replace(/\\/g, '/');
  if (workspace) {
    const ws = String(workspace).replace(/\\/g, '/').replace(/\/+$/, '');
    if (ws && out.startsWith(ws + '/')) out = out.slice(ws.length + 1);
  }
  while (out.startsWith('./')) out = out.slice(2);
  return out;
}

export function parsePositiveLine(value: unknown): number {
  const parsed = typeof value === 'number' ? Math.trunc(value) : parseInt(String(value ?? ''), 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
}

export function normalizeRelPath(p: string | null | undefined, workspace?: string): string {
  return stripWorkspacePrefix(p, workspace).replace(/^\/+/, '');
}

export function parseExcludePatterns(raw: string | null | undefined): string[] {
  if (!raw) return [];
  return String(raw)
    .split(/[,\r\n]+/)
    .map((entry) => normalizeRelPath(entry.trim()))
    .filter(Boolean)
    .map((entry) => (entry.endsWith('/') ? entry + '**' : entry));
}

export function globToRegExp(pattern: string): RegExp {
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

export function compileExcludeMatchers(raw: string | string[] | null | undefined): RegExp[] {
  const patterns = Array.isArray(raw) ? raw : parseExcludePatterns(raw);
  return patterns.map(globToRegExp);
}

export function isExcluded(relPath: string | null | undefined, matchers: readonly RegExp[] | null | undefined): boolean {
  if (!matchers || !matchers.length) return false;
  const rel = normalizeRelPath(relPath);
  if (!rel) return false;
  return matchers.some((re) => re.test(rel));
}

export function isShellShebangBuffer(buf: Buffer | null | undefined): boolean {
  if (!buf || buf.length < 4) return false;
  if (buf[0] !== 0x23 || buf[1] !== 0x21) return false;
  if (buf.indexOf(0) !== -1) return false;
  const nl = buf.indexOf(0x0a);
  const firstLine = (nl === -1 ? buf : buf.subarray(0, nl)).toString('utf8').replace(/\r$/, '');
  return SHEBANG_RE.test(firstLine);
}

export function isShellShebangFile(filePath: string): boolean {
  const rel = normalizeRelPath(filePath);
  if (!rel || NON_SHELL_NAME_RE.test(rel)) return false;
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch {
    return false;
  }
  if (!stat.isFile() || stat.size === 0 || stat.size > MAX_SHEBANG_BYTES) return false;
  let fd: number | undefined;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(Math.min(stat.size, SHEBANG_PROBE_BYTES));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    return isShellShebangBuffer(buf.subarray(0, n));
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Best-effort close.
      }
    }
  }
}

function readNulPaths(stdinBuf: Buffer | null | undefined): string[] {
  if (!stdinBuf || !stdinBuf.length) return [];
  return stdinBuf.toString('utf8').split('\0').filter(Boolean);
}

function runCli(args: string[]): void {
  const mode = args[0];
  if (mode !== '--filter-exclude' && mode !== '--filter-shebang') {
    throw new Error('Unknown mode: ' + mode);
  }
  const rawExclude = process.env['INPUT_EXCLUDE-PATHS'] || '';
  const matchers = compileExcludeMatchers(rawExclude);
  const paths = readNulPaths(fs.readFileSync(0));
  const out: string[] = [];
  for (const p of paths) {
    if (matchers.length && isExcluded(p, matchers)) continue;
    if (mode === '--filter-shebang' && !isShellShebangFile(p)) continue;
    out.push(p);
  }
  if (out.length) process.stdout.write(out.join('\0') + '\0');
}

if (require.main === module) {
  runCli(process.argv.slice(2));
}
