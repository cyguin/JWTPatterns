const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { jwtVerify, importSPKI } = require('jose');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/alg_none.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jose');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'alg_none.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jose/tests/02_alg_none.test.js' }, null, 2) + '\n');
}

describe('alg_none', () => {
  it('should test none algorithm attack', async () => {
    const publicKey = await importSPKI(rsaPublic, 'RS256');
    try {
      const { payload } = await jwtVerify(corpus.token, publicKey);
      writeResult('VULNERABLE', `jose accepted alg:none token. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('SAFE', `jose rejected alg:none: ${err.message}`);
    }
  });
});
