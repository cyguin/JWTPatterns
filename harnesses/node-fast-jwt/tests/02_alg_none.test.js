const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { createVerifier } = require('fast-jwt');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/alg_none.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-fast-jwt');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'alg_none.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-fast-jwt/tests/02_alg_none.test.js' }, null, 2) + '\n');
}

describe('alg_none', () => {
  it('should test none algorithm attack', () => {
    const verify = createVerifier({ key: rsaPublic });
    try {
      const payload = verify(corpus.token);
      writeResult('VULNERABLE', `fast-jwt accepted alg:none token. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('SAFE', `fast-jwt rejected alg:none: ${err.message}`);
    }
  });
});
