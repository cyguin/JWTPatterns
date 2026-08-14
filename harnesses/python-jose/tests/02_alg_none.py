import json
from pathlib import Path
from jose import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'alg_none.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-jose'

def test_alg_none():
    try:
        payload = jwt.decode(CORPUS['token'], RSA_PUB, algorithms='RS256')
        result = 'VULNERABLE'
        note = f'python-jose accepted alg:none token. Decoded: {payload}'
    except Exception as e:
        result = 'SAFE'
        note = f'python-jose rejected alg:none: {e}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'alg_none.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-jose/tests/02_alg_none.py'}, indent=2) + '\n'
    )
