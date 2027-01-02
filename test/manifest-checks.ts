// Validate the published index, allowing Buildx's non-runnable attestations.
import assert from 'node:assert';
import fs from 'node:fs';

export interface ManifestDescriptor {
  digest?: string;
  platform?: {
    os?: string;
    architecture?: string;
  };
  annotations?: Record<string, string>;
}

export interface ImageIndex {
  schemaVersion?: number;
  manifests?: ManifestDescriptor[];
}

export function checkManifest(index: ImageIndex): void {
  assert.strictEqual(index.schemaVersion, 2, 'Expected a schema v2 index');
  assert.ok(Array.isArray(index.manifests), 'Expected a multi-platform index');
  const platforms: string[] = [];
  for (const manifest of index.manifests) {
    assert.match(manifest.digest || '', /^sha256:[a-f0-9]{64}$/, 'Invalid manifest digest');
    const platform = manifest.platform || {};
    if (
      platform.os === 'unknown' &&
      platform.architecture === 'unknown' &&
      manifest.annotations?.['vnd.docker.reference.type'] === 'attestation-manifest'
    ) {
      continue;
    }
    platforms.push(platform.os + '/' + platform.architecture);
  }
  assert.deepStrictEqual(
    platforms.sort(),
    ['linux/amd64', 'linux/arm64'],
    'Expected exactly one runnable manifest for each supported platform'
  );
}

if (require.main === module) {
  assert.ok(process.argv[2], 'Usage: node dist/test/manifest-checks.js <manifest.json>');
  checkManifest(JSON.parse(fs.readFileSync(process.argv[2], 'utf8')) as ImageIndex);
  console.log('PASS: published index contains linux/amd64 and linux/arm64');
}
