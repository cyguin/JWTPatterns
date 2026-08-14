import json
from pathlib import Path
from jose import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'empty_signature.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-jose'

def test_empty_signature():
    try:
        payload = jwt.decode(CORPUS['empty_sig_token'], RSA_PUB, algorithms='RS256')
        result = 'VULNERABLE'
        note = f'python-jose accepted token with empty signature. Decoded: {payload}'
    except Exception as e:
        result = 'SAFE'
        note = f'python-jose rejected empty signature: {e}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'empty_signature.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-jose/tests/06_empty_signature.py'}, indent=2) + '\n'
    )
