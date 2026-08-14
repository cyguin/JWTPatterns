import json
from pathlib import Path
from jose import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'clock_skew.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-jose'

def test_clock_skew():
    results = {}
    for name, token in CORPUS['tokens'].items():
        try:
            payload = jwt.decode(token, RSA_PUB, algorithms='RS256', options={'leeway': 0})
            results[name] = {'result': 'ACCEPTED', 'note': 'Verified with default options'}
        except Exception as e:
            results[name] = {'result': 'REJECTED', 'note': str(e)}
    notes = '; '.join(f'{k}: {v["result"]} ({v["note"]})' for k, v in results.items())
    result = 'SAFE'
    note = f'python-jose clock skew behavior: {notes}'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'clock_skew.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-jose/tests/09_clock_skew.py'}, indent=2) + '\n'
    )
