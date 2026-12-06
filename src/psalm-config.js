// Generate an ephemeral /tmp/psalm.xml so Psalm runs strictly on in-repo
// files without writing into $WORKSPACE (which may be mounted read-only).
'use strict';

const fs = require('fs');
const path = require('path');

const ws = path.resolve(process.argv[2] || process.cwd());
const out = process.argv[3] || '/tmp/psalm.xml';
const skip = new Set(['.git', 'node_modules', 'vendor', '.terraform']);
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const ignores = [];
(function walk(dir) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const p = path.join(dir, e.name);
    if (skip.has(e.name)) ignores.push(p);
    else walk(p);
  }
})(ws);

const lines = [
  '<?xml version="1.0"?>',
  '<psalm errorLevel="8" resolveFromConfigFile="false" findUnusedBaselineEntry="false" findUnusedCode="false">',
  '  <projectFiles>',
  '    <directory name="' + esc(ws) + '" />'
];
if (ignores.length) {
  lines.push('    <ignoreFiles allowMissingFiles="true">');
  ignores.forEach(d => lines.push('      <directory name="' + esc(d) + '" />'));
  lines.push('    </ignoreFiles>');
}
lines.push('  </projectFiles>', '</psalm>', '');

fs.writeFileSync(out, lines.join('\n'));
