const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const TMP = path.join(ROOT, 'results', 'tmp');

const variants = [
  'alg_confusion_rs256_hs256',
  'alg_none',
  'alg_none_case_variants',
  'jwk_injection',
  'jku_injection',
  'empty_signature',
  'kid_sqli',
  'crit_unknown',
  'clock_skew',
];

const libraries = [
  { dir: 'node-jsonwebtoken', key: 'jsonwebtoken' },
  { dir: 'node-jose', key: 'jose' },
  { dir: 'node-fast-jwt', key: 'fast-jwt' },
  { dir: 'python-pyjwt', key: 'pyjwt' },
  { dir: 'python-jose', key: 'python-jose' },
  { dir: 'go-golang-jwt', key: 'golang-jwt' },
  { dir: 'go-lestrrat-jwx', key: 'lestrrat-jwx' },
  { dir: 'dotnet-system-identitymodel', key: 'dotnet-system-identitymodel' },
];

function readNodeVersion(libDir, pkgName) {
  try {
    const p = require(path.join(ROOT, 'harnesses', libDir, 'node_modules', pkgName, 'package.json'));
    return p.version;
  } catch { return 'unknown'; }
}

// Reads the exact-pinned version from a harness requirements.txt.
// Matches lines of the form: <PackageName>[extras]==x.y.z
// The match is case-insensitive on the package name to handle PyJWT vs pyjwt.
function readPyVersion(hDir, pipName) {
  try {
    const reqPath = path.join(ROOT, 'harnesses', hDir, 'requirements.txt');
    const lines = fs.readFileSync(reqPath, 'utf8').split('\n');
    const re = new RegExp(`^${pipName}(?:\\[[^\\]]*\\])?==([^\\s]+)`, 'i');
    for (const line of lines) {
      const m = line.trim().match(re);
      if (m) return m[1];
    }
    return 'unknown';
  } catch { return 'unknown'; }
}

function readGoVersion(goModDir, modPath) {
  try {
    const goMod = fs.readFileSync(path.join(ROOT, 'harnesses', goModDir, 'go.mod'), 'utf8');
    const line = goMod.split('\n').find(l => l.trim().replace(/^require\s+/, '').startsWith(modPath));
    if (line) {
      const parts = line.split(' ').filter(s => s.length > 0);
      return parts[parts.length - 1].trim();
    }
    return 'unknown';
  } catch { return 'unknown'; }
}

function readDotnetVersion() {
  try {
    const csproj = fs.readFileSync(path.join(ROOT, 'harnesses', 'dotnet-system-identitymodel', 'JwtPatterns.csproj'), 'utf8');
    const m = csproj.match(/Microsoft\.IdentityModel\.JsonWebTokens\"\s*Version=\"([^\"]+)\"/);
    if (m) return m[1];
    return 'unknown';
  } catch { return 'unknown'; }
}

const matrix = {
  generated: new Date().toISOString(),
  library_versions: {
    jsonwebtoken: readNodeVersion('node-jsonwebtoken', 'jsonwebtoken'),
    jose: readNodeVersion('node-jose', 'jose'),
    'fast-jwt': readNodeVersion('node-fast-jwt', 'fast-jwt'),
    pyjwt: readPyVersion('python-pyjwt', 'PyJWT'),
    'python-jose': readPyVersion('python-jose', 'python-jose'),
    'golang-jwt': readGoVersion('go-golang-jwt', 'github.com/golang-jwt/jwt/v5'),
    'lestrrat-jwx': readGoVersion('go-lestrrat-jwx', 'github.com/lestrrat-go/jwx/v2'),
    'dotnet-system-identitymodel': readDotnetVersion(),
  },
  results: {},
};

for (const variant of variants) {
  matrix.results[variant] = {};
  for (const lib of libraries) {
    const resultPath = path.join(TMP, lib.dir, `${variant}.json`);
    let entry;
    try {
      entry = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
    } catch {
      entry = { result: 'ERROR', note: `Result file not found: ${resultPath}`, reproducer: null };
    }
    matrix.results[variant][lib.key] = entry;
  }
}

fs.writeFileSync(path.join(ROOT, 'results', 'matrix.json'), JSON.stringify(matrix, null, 2) + '\n');
console.log('matrix.json written');
