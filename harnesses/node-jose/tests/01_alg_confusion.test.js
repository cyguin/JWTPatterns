const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { jwtVerify, importSPKI } = require('jose');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/alg_confusion_rs256_hs256.json'), 'utf8'));

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jose');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'alg_confusion_rs256_hs256.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jose/tests/01_alg_confusion.test.js' }, null, 2) + '\n');
}

describe('alg_confusion_rs256_hs256', () => {
  it('should test algorithm confusion attack', async () => {
    const publicKey = await importSPKI(corpus.keys.rsa_public, 'RS256');
    try {
      const { payload } = await jwtVerify(corpus.forged_token, publicKey);
      writeResult('VULNERABLE', `jose accepted forged HS256 token with public key as HMAC secret. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('SAFE', `jose rejected algorithm confusion: ${err.message}`);
    }
  });
});
