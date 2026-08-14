const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { createVerifier } = require('fast-jwt');

const corpus = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../fixtures/corpus/alg_none_case_variants.json'), 'utf8'));
const rsaPublic = fs.readFileSync(path.resolve(__dirname, '../../../fixtures/keys/rsa_public.pem'), 'utf8');

function writeResult(result, note) {
  const dir = path.resolve(__dirname, '../../../results/tmp/node-fast-jwt');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'alg_none_case_variants.json'), JSON.stringify({ result, note, reproducer: 'harnesses/node-fast-jwt/tests/03_alg_none_case_variants.test.js' }, null, 2) + '\n');
}

describe('alg_none_case_variants', () => {
  it('should test case variants of none algorithm', () => {
    const verify = createVerifier({ key: rsaPublic });
    const results = [];
    for (const t of corpus.tokens) {
      try {
        const payload = verify(t.token);
        results.push({ alg: t.alg, result: 'VULNERABLE', payload });
      } catch (err) {
        results.push({ alg: t.alg, result: 'SAFE', error: err.message });
      }
    }
    const vulnerable = results.filter(r => r.result === 'VULNERABLE');
    if (vulnerable.length > 0) {
      writeResult('VULNERABLE', `fast-jwt accepted ${vulnerable.length}/${results.length} none case variants. Details: ${JSON.stringify(results)}`);
    } else {
      writeResult('SAFE', `All ${results.length} none case variants rejected.`);
    }
  });
});
