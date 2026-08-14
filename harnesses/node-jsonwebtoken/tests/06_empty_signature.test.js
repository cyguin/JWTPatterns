const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/empty_signature.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-jsonwebtoken');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'empty_signature.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-jsonwebtoken/tests/06_empty_signature.test.js' }, null, 2) + '\n');
}

describe('empty_signature', () => {
  it('should test empty signature attack', () => {
    try {
      const decoded = jwt.verify(corpus.empty_sig_token, rsaPublic);
      writeResult('VULNERABLE', `jsonwebtoken accepted token with empty signature. Decoded: ${JSON.stringify(decoded)}`);
    } catch (err) {
      writeResult('SAFE', `jsonwebtoken rejected empty signature: ${err.message}`);
    }
  });
});
