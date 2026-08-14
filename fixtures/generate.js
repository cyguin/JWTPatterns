const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const keysDir = path.join(__dirname, 'keys');
const corpusDir = path.join(__dirname, 'corpus');

const rsaPrivate = fs.readFileSync(path.join(keysDir, 'rsa_private.pem'), 'utf8');
const rsaPublic = fs.readFileSync(path.join(keysDir, 'rsa_public.pem'), 'utf8');

function b64url(buf) {
  return buf.toString('base64url');
}

function encodeJose(header, payload) {
  const h = b64url(Buffer.from(JSON.stringify(header)));
  const p = b64url(Buffer.from(JSON.stringify(payload)));
  return { header, payload, token: `${h}.${p}` };
}

const now = Math.floor(Date.now() / 1000);
const payload = { sub: 'test', iat: now };

// 1. alg_confusion_rs256_hs256
const validToken = jwt.sign(payload, rsaPrivate, { algorithm: 'RS256' });
const forgedHeader = { alg: 'HS256', typ: 'JWT' };
const forgedPayload = payload;
const forgedToken = encodeJose(forgedHeader, forgedPayload).token + '.' + b64url(Buffer.from(rsaPublic));
const corpus1 = {
  description: 'Algorithm confusion: RS256 token, HS256 forged with public key as HMAC secret',
  valid_token: validToken,
  forged_token: forgedToken,
  keys: { rsa_public: rsaPublic }
};

// 2. alg_none
const noneHeader = { alg: 'none', typ: 'JWT' };
const noneEncoded = encodeJose(noneHeader, payload);
const corpus2 = {
  description: 'alg: none token with no signature',
  token: `${noneEncoded.token}.`,
  header: noneHeader,
  payload: payload
};

// 3. alg_none_case_variants
const caseVariants = ['NONE', 'nOnE', 'None', '\nnone'];
const caseTokens = caseVariants.map(alg => {
  const h = { alg, typ: 'JWT' };
  const e = encodeJose(h, payload);
  return { alg, token: `${e.token}.` };
});
const corpus3 = {
  description: 'Case variants of alg: none',
  tokens: caseTokens
};

// 4. jwk_injection
const attackerKeyPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const attackerPublic = attackerKeyPair.publicKey;
const attackerPrivate = attackerKeyPair.privateKey;
const jwk = {
  kty: 'RSA',
  n: crypto.createPublicKey(attackerPublic).export({ format: 'jwk' }).n,
  e: crypto.createPublicKey(attackerPublic).export({ format: 'jwk' }).e,
  alg: 'RS256'
};
const jwkToken = jwt.sign(payload, attackerPrivate, { algorithm: 'RS256', header: { jwk } });
const corpus4 = {
  description: 'JWK injection: attacker signs with own key, embeds jwk in header',
  token: jwkToken,
  attacker_public_pem: attackerPublic,
  jwk: jwk
};

// 5. jku_injection
const jkuToken = jwt.sign(payload, rsaPrivate, { algorithm: 'RS256', header: { jku: 'http://localhost:9999/.well-known/jwks.json' } });
const corpus5 = {
  description: 'JKU injection: header contains jku pointing to localhost',
  token: jkuToken,
  jku: 'http://localhost:9999/.well-known/jwks.json'
};

// 6. empty_signature
const esHeader = { alg: 'RS256', typ: 'JWT' };
const esEncoded = encodeJose(esHeader, payload);
const corpus6 = {
  description: 'Empty signature: valid RS256 header/payload with no signature (trailing dot)',
  valid_token: jwt.sign(payload, rsaPrivate, { algorithm: 'RS256' }),
  empty_sig_token: `${esEncoded.token}.`
};

// 7. kid_sqli
const kidToken = jwt.sign(payload, rsaPrivate, { algorithm: 'RS256', header: { kid: "' OR '1'='1" } });
const corpus7 = {
  description: 'KID SQL injection: kid header contains SQL injection payload',
  token: kidToken,
  kid: "' OR '1'='1"
};

// 8. crit_unknown
const critToken = jwt.sign(payload, rsaPrivate, { algorithm: 'RS256', header: { crit: ['x-custom'], 'x-custom': 'value' } });
const corpus8 = {
  description: 'Unknown crit header: header contains crit with x-custom',
  token: critToken,
  crit: ['x-custom'],
  'x-custom': 'value'
};

// 9. clock_skew
const corpus9 = {
  description: 'Clock skew: tokens with nbf in future and exp in past',
  tokens: {
    nbf_60s_future: jwt.sign({ ...payload, nbf: now + 60 }, rsaPrivate, { algorithm: 'RS256' }),
    nbf_300s_future: jwt.sign({ ...payload, nbf: now + 300 }, rsaPrivate, { algorithm: 'RS256' }),
    exp_60s_past: jwt.sign({ ...payload, exp: now - 60 }, rsaPrivate, { algorithm: 'RS256' }),
    exp_300s_past: jwt.sign({ ...payload, exp: now - 300 }, rsaPrivate, { algorithm: 'RS256' })
  },
  reference_iat: now
};

const variants = [
  'alg_confusion_rs256_hs256',
  'alg_none',
  'alg_none_case_variants',
  'jwk_injection',
  'jku_injection',
  'empty_signature',
  'kid_sqli',
  'crit_unknown',
  'clock_skew'
];

const corpus = [corpus1, corpus2, corpus3, corpus4, corpus5, corpus6, corpus7, corpus8, corpus9];

variants.forEach((name, i) => {
  const fp = path.join(corpusDir, `${name}.json`);
  fs.writeFileSync(fp, JSON.stringify(corpus[i], null, 2) + '\n');
  console.log(`Wrote ${fp}`);
});

console.log('Corpus generation complete.');
