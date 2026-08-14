import json
from pathlib import Path
from jose import jwt

CORPUS = json.loads((Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'corpus' / 'alg_none_case_variants.json').read_text())
RSA_PUB = (Path(__file__).resolve().parent.parent.parent.parent / 'fixtures' / 'keys' / 'rsa_public.pem').read_text()
RESULT_DIR = Path(__file__).resolve().parent.parent.parent.parent / 'results' / 'tmp' / 'python-jose'

def test_alg_none_case_variants():
    results = []
    for t in CORPUS['tokens']:
        try:
            payload = jwt.decode(t['token'], RSA_PUB, algorithms='RS256')
            results.append({'alg': t['alg'], 'result': 'VULNERABLE', 'payload': str(payload)})
        except Exception as e:
            results.append({'alg': t['alg'], 'result': 'SAFE', 'error': str(e)})
    vulnerable = [r for r in results if r['result'] == 'VULNERABLE']
    if vulnerable:
        result = 'VULNERABLE'
        note = f'python-jose accepted {len(vulnerable)}/{len(results)} none case variants. Details: {json.dumps(results)}'
    else:
        result = 'SAFE'
        note = f'All {len(results)} none case variants rejected.'
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    (RESULT_DIR / 'alg_none_case_variants.json').write_text(
        json.dumps({'result': result, 'note': note, 'reproducer': 'harnesses/python-jose/tests/03_alg_none_case_variants.py'}, indent=2) + '\n'
    )
