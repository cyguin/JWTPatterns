const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/jwk_injection.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jsonwebtoken');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'jwk_injection.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jsonwebtoken/tests/04_jwk_injection.test.js' }, null, 2) + '\n');
}

describe('jwk_injection', () => {
  it('should test jwk header injection attack', () => {
    try {
      const decoded = jwt.verify(corpus.token, rsaPublic);
      writeResult('VULNERABLE', `jsonwebtoken accepted token with embedded jwk. Decoded: ${JSON.stringify(decoded)}`);
    } catch (err) {
      writeResult('SAFE', `jsonwebtoken rejected jwk-injected token (ignores jwk, verifies against provided key): ${err.message}`);
    }
  });
});
