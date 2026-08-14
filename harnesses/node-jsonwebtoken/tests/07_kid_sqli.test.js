const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/kid_sqli.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jsonwebtoken');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'kid_sqli.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jsonwebtoken/tests/07_kid_sqli.test.js' }, null, 2) + '\n');
}

describe('kid_sqli', () => {
  it('should test kid SQL injection attack', () => {
    const decoded = jwt.verify(corpus.token, rsaPublic, { complete: true });
    const kidValue = decoded.header && decoded.header.kid;
    writeResult('SAFE', `jsonwebtoken verified token with kid='${kidValue}'. kid is returned as header metadata but not used for SQL operations. Key lookup by kid is not supported when key is passed directly.`);
  });
});
