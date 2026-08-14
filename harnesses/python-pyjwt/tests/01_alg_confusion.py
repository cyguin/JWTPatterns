import json
from pathlib import Path
import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'alg_confusion_rs256_hs256.json').read_text())
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-pyjwt'

def test_alg_confusion():
    rsa_pub = CORPUS['keys']['rsa_public']
    try:
        payload = jwt.decode(CORPUS['forged_token'], rsa_pub, algorithms=['HS256', 'RS256'])
        result = 'VULNERABLE'
        note = f'PyJWT accepted forged HS256 token with public key as HMAC secret. Decoded: {payload}'
    except Exception as e:
        result = 'SAFE'
        note = f'PyJWT rejected algorithm confusion: {e}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'alg_confusion_rs256_hs256.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-pyjwt/tests/01_alg_confusion.py'}, indent=2) + '\n'
    )
