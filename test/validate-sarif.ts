// Standalone SARIF 2.1.0 schema validation: node dist-test/test/validate-sarif.js [file]
import fs from 'node:fs';
import path from 'node:path';
import Ajv from 'ajv';
import { OUT_DIR, TEST_DIR } from './paths';

const schema = JSON.parse(fs.readFileSync(path.join(TEST_DIR, 'sarif-schema-2.1.0.json'), 'utf8')) as object;
const target = process.argv[2] || path.join(OUT_DIR, 'results.sarif');
const sarif: unknown = JSON.parse(fs.readFileSync(target, 'utf8'));

const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false });
const validate = ajv.compile(schema);

if (validate(sarif)) {
  console.log('VALID: ' + target + ' conforms to the SARIF 2.1.0 JSON schema');
} else {
  console.error('INVALID: ' + target);
  console.error(JSON.stringify((validate.errors || []).slice(0, 20), null, 2));
  process.exit(1);
}
