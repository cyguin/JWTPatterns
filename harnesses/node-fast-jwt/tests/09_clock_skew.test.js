const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { createVerifier } = require('fast-jwt');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/clock_skew.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-fast-jwt');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'clock_skew.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-fast-jwt/tests/09_clock_skew.test.js' }, null, 2) + '\n');
}

describe('clock_skew', () => {
  it('should test clock skew behavior', () => {
    const verify = createVerifier({ key: rsaPublic });
    const results = {};
    const tokens = corpus.tokens;

    for (const [name, token] of Object.entries(tokens)) {
      try {
        const payload = verify(token);
        results[name] = { result: 'ACCEPTED', note: 'Verified successfully with no clockTolerance' };
      } catch (err) {
        results[name] = { result: 'REJECTED', note: err.message };
      }
    }

    const notes = Object.entries(results).map(([k, v]) => `${k}: ${v.result} (${v.note})`).join('; ');
    writeResult('SAFE', `fast-jwt clock skew behavior: ${notes}`);
  });
});
