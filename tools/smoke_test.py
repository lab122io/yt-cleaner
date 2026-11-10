"""Requires project dependencies and configured environment; no real Google requests."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import app
with app.test_client() as c:
    for path in ('/','/healthz','/privacy','/terms'):
        r=c.get(path)
        assert r.status_code == 200,(path,r.status_code)
        print('PASS',path)
    r=c.post('/channel/start',data={})
    assert r.status_code in (400,403),r.status_code
    print('PASS CSRF rejection /channel/start',r.status_code)
print('Flask OFFLINE smoke test passed. Live Google OAuth and real YouTube still UNTESTED.')
