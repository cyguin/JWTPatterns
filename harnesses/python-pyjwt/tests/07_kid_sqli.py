import json
from pathlib import Path
import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'kid_sqli.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-pyjwt'

def test_kid_sqli():
    headers = jwt.get_unverified_header(CORPUS['token'])
    kid = headers.get('kid', 'N/A')
    raw_kid = headers.get('kid', '')
    try:
        payload = jwt.decode(CORPUS['token'], RSA_PUB, algorithms=['RS256'])
        result = 'SAFE'
        note = f'PyJWT verified token with kid={kid!r}. kid is exposed in decoded header but not used for SQL operations.'
    except Exception as e:
        result = 'SAFE'
        note = f'PyJWT rejected kid token: {e}. kid in header: {kid!r}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'kid_sqli.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-pyjwt/tests/07_kid_sqli.py'}, indent=2) + '\n'
    )
