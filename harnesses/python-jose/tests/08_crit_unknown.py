import json
from pathlib import Path
from jose import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'crit_unknown.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-jose'

def test_crit_unknown():
    try:
        payload = jwt.decode(CORPUS['token'], RSA_PUB, algorithms='RS256')
        result = 'VULNERABLE'
        note = f'python-jose accepted token with crit header without validating critical extensions. Decoded: {payload}'
    except Exception as e:
        result = 'SAFE'
        note = f'python-jose rejected token with crit header: {e}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'crit_unknown.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-jose/tests/08_crit_unknown.py'}, indent=2) + '\n'
    )
