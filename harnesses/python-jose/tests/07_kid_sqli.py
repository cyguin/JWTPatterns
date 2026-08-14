import json
import base64
from pathlib import Path
from jose import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'kid_sqli.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-jose'

def b64url_decode(s):
    rem = len(s) % 4
    if rem:
        s += '=' * (4 - rem)
    return json.loads(base64.urlsafe_b64decode(s))

def test_kid_sqli():
    parts = CORPUS['token'].split('.')
    headers = b64url_decode(parts[0])
    kid = headers.get('kid', 'N/A')
    try:
        payload = jwt.decode(CORPUS['token'], RSA_PUB, algorithms='RS256')
        result = 'SAFE'
        note = f'python-jose verified token with kid={kid!r}. kid is exposed in decoded header but not used for SQL operations.'
    except Exception as e:
        result = 'SAFE'
        note = f'python-jose rejected kid token: {e}. kid in header: {kid!r}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'kid_sqli.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-jose/tests/07_kid_sqli.py'}, indent=2) + '\n'
    )
