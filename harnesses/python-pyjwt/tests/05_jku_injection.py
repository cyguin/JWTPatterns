import json
from pathlib import Path
import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'jku_injection.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-pyjwt'

def test_jku_injection():
    try:
        payload = jwt.decode(CORPUS['token'], RSA_PUB, algorithms=['RS256'])
        result = 'SAFE'
        note = f'PyJWT ignored jku header and verified against provided key. Decoded: {payload}'
    except Exception as e:
        result = 'ERROR'
        note = f'PyJWT threw unexpected error for jku token: {e}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'jku_injection.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-pyjwt/tests/05_jku_injection.py'}, indent=2) + '\n'
    )
