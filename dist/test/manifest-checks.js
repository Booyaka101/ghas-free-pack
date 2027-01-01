"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkManifest = checkManifest;
// Validate the published index, allowing Buildx's non-runnable attestations.
const node_assert_1 = __importDefault(require("node:assert"));
const node_fs_1 = __importDefault(require("node:fs"));
function checkManifest(index) {
    node_assert_1.default.strictEqual(index.schemaVersion, 2, 'Expected a schema v2 index');
    node_assert_1.default.ok(Array.isArray(index.manifests), 'Expected a multi-platform index');
    const platforms = [];
    for (const manifest of index.manifests) {
        node_assert_1.default.match(manifest.digest || '', /^sha256:[a-f0-9]{64}$/, 'Invalid manifest digest');
        const platform = manifest.platform || {};
        if (platform.os === 'unknown' &&
            platform.architecture === 'unknown' &&
            manifest.annotations?.['vnd.docker.reference.type'] === 'attestation-manifest') {
            continue;
        }
        platforms.push(platform.os + '/' + platform.architecture);
    }
    node_assert_1.default.deepStrictEqual(platforms.sort(), ['linux/amd64', 'linux/arm64'], 'Expected exactly one runnable manifest for each supported platform');
}
if (require.main === module) {
    node_assert_1.default.ok(process.argv[2], 'Usage: node dist/test/manifest-checks.js <manifest.json>');
    checkManifest(JSON.parse(node_fs_1.default.readFileSync(process.argv[2], 'utf8')));
    console.log('PASS: published index contains linux/amd64 and linux/arm64');
}
