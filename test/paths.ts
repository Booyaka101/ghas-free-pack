import fs from 'node:fs';
import path from 'node:path';

// Compiled test modules live under dist-test/test/ while fixtures and outputs stay in test/.
const parentDir = path.resolve(__dirname, '..');
export const REPO_ROOT = fs.existsSync(path.join(parentDir, 'Dockerfile'))
  ? parentDir
  : path.resolve(parentDir, '..');
export const TEST_DIR = path.join(REPO_ROOT, 'test');
export const OUT_DIR = path.join(TEST_DIR, 'out');
export const COMPILED_TEST_DIR = __dirname;
