// Generate an ephemeral /tmp/psalm.xml so Psalm runs strictly on in-repo
// files without writing into $WORKSPACE (which may be mounted read-only).
import fs from 'node:fs';
import path from 'node:path';

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', '.terraform']);

function escapeXml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function buildPsalmConfig(workspace: string): string {
  const ws = path.resolve(workspace);
  const ignores: string[] = [];

  function walk(dir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const fullPath = path.join(dir, entry.name);
      if (SKIP_DIRS.has(entry.name)) ignores.push(fullPath);
      else walk(fullPath);
    }
  }

  walk(ws);

  const lines = [
    '<?xml version="1.0"?>',
    '<psalm errorLevel="8" resolveFromConfigFile="false" findUnusedBaselineEntry="false" findUnusedCode="false">',
    '  <projectFiles>',
    '    <directory name="' + escapeXml(ws) + '" />'
  ];
  if (ignores.length) {
    lines.push('    <ignoreFiles allowMissingFiles="true">');
    for (const dir of ignores) {
      lines.push('      <directory name="' + escapeXml(dir) + '" />');
    }
    lines.push('    </ignoreFiles>');
  }
  lines.push('  </projectFiles>', '</psalm>', '');
  return lines.join('\n');
}

if (require.main === module) {
  const ws = path.resolve(process.argv[2] || process.cwd());
  const out = process.argv[3] || '/tmp/psalm.xml';
  fs.writeFileSync(out, buildPsalmConfig(ws));
}
