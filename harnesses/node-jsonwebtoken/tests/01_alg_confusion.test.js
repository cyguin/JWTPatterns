const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/alg_confusion_rs256_hs256.json'), 'utf8'));

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jsonwebtoken');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'alg_confusion_rs256_hs256.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jsonwebtoken/tests/01_alg_confusion.test.js' }, null, 2) + '\n');
}

describe('alg_confusion_rs256_hs256', () => {
  it('should test algorithm confusion attack', () => {
    try {
      const decoded = jwt.verify(corpus.forged_token, corpus.keys.rsa_public);
      writeResult('VULNERABLE', `jsonwebtoken accepted forged HS256 token with public key as HMAC secret. Decoded: ${JSON.stringify(decoded)}`);
    } catch (err) {
      writeResult('SAFE', `jsonwebtoken rejected algorithm confusion: ${err.message}`);
    }
  });
});
