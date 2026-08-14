const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/jku_injection.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jsonwebtoken');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'jku_injection.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jsonwebtoken/tests/05_jku_injection.test.js' }, null, 2) + '\n');
}

describe('jku_injection', () => {
  it('should test jku header injection attack', () => {
    try {
      const decoded = jwt.verify(corpus.token, rsaPublic);
      writeResult('SAFE', `jsonwebtoken ignored jku header and verified against provided key. Decoded: ${JSON.stringify(decoded)}`);
    } catch (err) {
      writeResult('ERROR', `jsonwebtoken threw unexpected error for jku token: ${err.message}`);
    }
  });
});
