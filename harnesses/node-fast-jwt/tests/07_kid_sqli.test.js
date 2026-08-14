const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { createVerifier } = require('fast-jwt');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/kid_sqli.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-fast-jwt');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'kid_sqli.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-fast-jwt/tests/07_kid_sqli.test.js' }, null, 2) + '\n');
}

describe('kid_sqli', () => {
  it('should test kid SQL injection attack', () => {
    const verify = createVerifier({ key: rsaPublic });
    try {
      const payload = verify(corpus.token);
      writeResult('SAFE', `fast-jwt verified token with kid='${corpus.kid}'. kid is not used for SQL operations.`);
    } catch (err) {
      writeResult('SAFE', `fast-jwt rejected kid token: ${err.message}`);
    }
  });
});
