const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const outDir = __dirname;

function writePem(filename, key) {
  fs.writeFileSync(path.join(outDir, filename), key, 'utf8');
}

// RSA-2048
{ const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  writePem('rsa_private.pem', privateKey);
  writePem('rsa_public.pem', publicKey); }

// EC P-256
{ const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  writePem('ec_private.pem', privateKey);
  writePem('ec_public.pem', publicKey); }

console.log('Keys generated in', outDir);
