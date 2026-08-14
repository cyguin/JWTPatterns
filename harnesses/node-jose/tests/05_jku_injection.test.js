const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { jwtVerify, importSPKI } = require('jose');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/jku_injection.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jose');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'jku_injection.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jose/tests/05_jku_injection.test.js' }, null, 2) + '\n');
}

describe('jku_injection', () => {
  it('should test jku header injection attack', async () => {
    const publicKey = await importSPKI(rsaPublic, 'RS256');
    try {
      const { payload } = await jwtVerify(corpus.token, publicKey);
      writeResult('SAFE', `jose ignored jku header and verified against provided key. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('ERROR', `jose threw unexpected error for jku token: ${err.message}`);
    }
  });
});
