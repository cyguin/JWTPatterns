const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { createVerifier } = require('fast-jwt');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/alg_confusion_rs256_hs256.json'), 'utf8'));

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-fast-jwt');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'alg_confusion_rs256_hs256.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-fast-jwt/tests/01_alg_confusion.test.js' }, null, 2) + '\n');
}

describe('alg_confusion_rs256_hs256', () => {
  it('should test algorithm confusion attack', () => {
    const verify = createVerifier({ key: corpus.keys.rsa_public });
    try {
      const payload = verify(corpus.forged_token);
      writeResult('VULNERABLE', `fast-jwt accepted forged HS256 token with public key as HMAC secret. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('SAFE', `fast-jwt rejected algorithm confusion: ${err.message}`);
    }
  });
});
