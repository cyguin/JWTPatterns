const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { createVerifier } = require('fast-jwt');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/jku_injection.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-fast-jwt');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'jku_injection.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-fast-jwt/tests/05_jku_injection.test.js' }, null, 2) + '\n');
}

describe('jku_injection', () => {
  it('should test jku header injection attack', () => {
    const verify = createVerifier({ key: rsaPublic });
    try {
      const payload = verify(corpus.token);
      writeResult('SAFE', `fast-jwt ignored jku header and verified against provided key. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('ERROR', `fast-jwt threw unexpected error for jku token: ${err.message}`);
    }
  });
});
