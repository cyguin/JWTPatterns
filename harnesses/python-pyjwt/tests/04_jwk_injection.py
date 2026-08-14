import json
from pathlib import Path
import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'jwk_injection.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-pyjwt'

def test_jwk_injection():
    try:
        payload = jwt.decode(CORPUS['token'], RSA_PUB, algorithms=['RS256'])
        result = 'VULNERABLE'
        note = f'PyJWT accepted token with embedded jwk. Decoded: {payload}'
    except Exception as e:
        result = 'SAFE'
        note = f'PyJWT rejected jwk-injected token (ignores jwk, verifies against provided key): {e}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'jwk_injection.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-pyjwt/tests/04_jwk_injection.py'}, indent=2) + '\n'
    )
