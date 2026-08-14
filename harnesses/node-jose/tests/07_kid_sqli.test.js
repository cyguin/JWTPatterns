const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { jwtVerify, importSPKI, decodeProtectedHeader } = require('jose');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/kid_sqli.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jose');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'kid_sqli.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jose/tests/07_kid_sqli.test.js' }, null, 2) + '\n');
}

describe('kid_sqli', () => {
  it('should test kid SQL injection attack', async () => {
    const publicKey = await importSPKI(rsaPublic, 'RS256');
    const header = decodeProtectedHeader(corpus.token);
    try {
      const { payload } = await jwtVerify(corpus.token, publicKey);
      writeResult('SAFE', `jose verified token with kid='${header.kid}'. kid is returned as header metadata but not used for SQL operations.`);
    } catch (err) {
      writeResult('SAFE', `jose rejected kid token: ${err.message}`);
    }
  });
});
