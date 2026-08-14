const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { jwtVerify, importSPKI } = require('jose');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/crit_unknown.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jose');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'crit_unknown.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jose/tests/08_crit_unknown.test.js' }, null, 2) + '\n');
}

describe('crit_unknown', () => {
  it('should test unknown crit header attack', async () => {
    const publicKey = await importSPKI(rsaPublic, 'RS256');
    try {
      const { payload } = await jwtVerify(corpus.token, publicKey);
      writeResult('VULNERABLE', `jose accepted token with crit header without validating critical extensions. Decoded: ${JSON.stringify(payload)}`);
    } catch (err) {
      writeResult('SAFE', `jose rejected token with crit header: ${err.message}`);
    }
  });
});
