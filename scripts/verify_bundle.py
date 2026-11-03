"""Verify the handoff ZIP in an isolated extraction with network disabled."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SMOKE = r"""
import json, socket
def offline(*args,**kwargs):
    raise AssertionError('Offline verification attempted a network connection')
socket.socket.connect=offline
from app import create_app
app=create_app({'TESTING':True})
c=app.test_client()
t=c.get('/api/session').json['csrf_token']
r=c.post('/api/auth/register',json={'username':'bundle-test','password':'Disposable-bundle-test-2026'},headers={'X-CSRF-Token':t})
assert r.status_code==200,r.data
t=r.json['csrf_token']
out=[]
for kind,value in [('url','https://example.com'),('message','See you at lunch tomorrow.')]:
    r=c.post('/api/scan',json={'kind':kind,'input':value},headers={'X-CSRF-Token':t})
    assert r.status_code==201,r.data
    assert 0<=r.json['score']<=100
    out.append({'kind':kind,'status':r.json['status'],'score':r.json['score'],'model_version':r.json['model_version']})
assert c.get('/api/history').json['total']==2
assert c.get('/api/analytics').json['totals']=={'url':1,'message':1}
for path in ['/','/static/style.css','/static/app.js','/static/vendor/chart.umd.js','/api/protection-profile','/api/model-report']:
    r=c.get(path)
    assert r.status_code==200,(path,r.status_code,r.data[:100])
print(json.dumps({'offline':True,'scans':out,'history_count':2,'assets':'passed'}))
"""


def main():
    archive = ROOT / "artifacts" / "AI-PhishGuard.zip"
    destination = Path(tempfile.mkdtemp(prefix="bundle-check-", dir=ROOT / "artifacts"))
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        for name in names:
            resolved = (destination / name).resolve()
            if not resolved.is_relative_to(destination.resolve()):
                raise ValueError("Unsafe archive path")
            if any(
                part in ("instance", ".venv", "raw", "edge-qa-profile")
                for part in Path(name).parts
            ):
                raise ValueError("Private/runtime data in bundle")
        manifest = json.loads(z.read("AI-PhishGuard/BUNDLE-MANIFEST.json"))
        for name, expected in manifest.items():
            if hashlib.sha256(z.read("AI-PhishGuard/" + name)).hexdigest() != expected:
                raise ValueError("Bundle checksum failed: " + name)
        z.extractall(destination)
    result = subprocess.run(
        [sys.executable, "-c", SMOKE],
        cwd=destination / "AI-PhishGuard",
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode:
        print(result.stdout)
        print(result.stderr)
        raise SystemExit(result.returncode)
    data = json.loads(result.stdout)
    data.update(
        bundle_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
        manifest_files=len(manifest),
    )
    (ROOT / "artifacts" / "bundle-verification.json").write_text(
        json.dumps(data, indent=2), encoding="utf-8"
    )
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
