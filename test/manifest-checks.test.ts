import assert from 'node:assert';
import { test } from 'node:test';
import { checkManifest, type ImageIndex, type ManifestDescriptor } from './manifest-checks';

const descriptor = (architecture: string): ManifestDescriptor => ({
  digest: 'sha256:' + 'a'.repeat(64),
  platform: { os: 'linux', architecture }
});

const index = (...manifests: ManifestDescriptor[]): ImageIndex => ({
  schemaVersion: 2,
  manifests
});

test('accepts both architectures in either order', () => {
  checkManifest(index(descriptor('arm64'), descriptor('amd64')));
});

test('accepts Buildx attestations alongside both architectures', () => {
  checkManifest(
    index(descriptor('amd64'), descriptor('arm64'), {
      digest: 'sha256:' + 'b'.repeat(64),
      platform: { os: 'unknown', architecture: 'unknown' },
      annotations: { 'vnd.docker.reference.type': 'attestation-manifest' }
    })
  );
});

const invalidCases: Array<[string, ImageIndex]> = [
  ['missing ARM64', index(descriptor('amd64'))],
  ['duplicate architecture', index(descriptor('amd64'), descriptor('arm64'), descriptor('arm64'))],
  ['unexpected architecture', index(descriptor('amd64'), descriptor('arm64'), descriptor('ppc64le'))],
  [
    'unidentified descriptor',
    index(descriptor('amd64'), descriptor('arm64'), {
      digest: 'sha256:' + 'c'.repeat(64),
      platform: { os: 'unknown', architecture: 'unknown' }
    })
  ],
  ['invalid digest', index(descriptor('amd64'), { ...descriptor('arm64'), digest: 'invalid' })],
  ['single-platform manifest', { schemaVersion: 2 }],
  ['wrong schema', { ...index(descriptor('amd64'), descriptor('arm64')), schemaVersion: 1 }]
];

for (const [name, value] of invalidCases) {
  test('rejects ' + name, () => assert.throws(() => checkManifest(value)));
}
