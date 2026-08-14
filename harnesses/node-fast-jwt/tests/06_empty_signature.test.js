const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { createVerifier } = require('fast-jwt');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/empty_signature.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-fast-jwt');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'empty_signature.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-fast-jwt/tests/06_empty_signature.test.js' }, null, 2) + '\n');
}

describe('empty_signature', () => {
  it('should test empty signature attack', () => {
    const verify = createVerifier({ key: rsaPublic });
    try {
      const payload = verify(corpus.empty_sig_token);
      writeResult('VULNERABLE', `fast-jwt accepted token with empty signature. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('SAFE', `fast-jwt rejected empty signature: ${err.message}`);
    }
  });
});
