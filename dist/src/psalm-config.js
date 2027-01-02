"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildPsalmConfig = buildPsalmConfig;
// Generate an ephemeral /tmp/psalm.xml so Psalm runs strictly on in-repo
// files without writing into $WORKSPACE (which may be mounted read-only).
const node_fs_1 = __importDefault(require("node:fs"));
const node_path_1 = __importDefault(require("node:path"));
const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', '.terraform']);
function escapeXml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}
function buildPsalmConfig(workspace) {
    const ws = node_path_1.default.resolve(workspace);
    const ignores = [];
    function walk(dir) {
        let entries;
        try {
            entries = node_fs_1.default.readdirSync(dir, { withFileTypes: true });
        }
        catch {
            return;
        }
        for (const entry of entries) {
            if (!entry.isDirectory())
                continue;
            const fullPath = node_path_1.default.join(dir, entry.name);
            if (SKIP_DIRS.has(entry.name))
                ignores.push(fullPath);
            else
                walk(fullPath);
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
    const ws = node_path_1.default.resolve(process.argv[2] || process.cwd());
    const out = process.argv[3] || '/tmp/psalm.xml';
    node_fs_1.default.writeFileSync(out, buildPsalmConfig(ws));
}
