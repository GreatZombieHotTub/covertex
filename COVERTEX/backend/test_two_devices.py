"""Integration test: independent sender/receiver processes and persistent receiver state."""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent
client = httpx.Client(timeout=20, trust_env=False)


def start(state, port):
    env = dict(os.environ, COVERTEX_STATE_DIR=str(state))
    return subprocess.Popen([sys.executable, '-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', str(port)], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def ready(port):
    for _ in range(80):
        try:
            r = client.get(f'http://127.0.0.1:{port}/')
            if r.status_code == 200: return
        except httpx.HTTPError: pass
        time.sleep(.1)
    raise RuntimeError('Server failed to start')


def run():
    with tempfile.TemporaryDirectory() as temp:
        receiver, sender = Path(temp)/'receiver', Path(temp)/'sender'
        processes = [start(receiver,8000), start(sender,8001)]
        try:
            ready(8000); ready(8001)
            rid = client.get('http://127.0.0.1:8000/api/identity').json()
            sid = client.get('http://127.0.0.1:8001/api/identity').json()
            trust = client.post('http://127.0.0.1:8000/api/trust-sender', json={'fingerprint':sid['signing_fingerprint']})
            assert trust.status_code == 200, trust.text
            payload = {'message':'Test flood near the bridge', 'receiver_url':'http://127.0.0.1:8000', 'receiver_fingerprint':rid['exchange_fingerprint']}
            bad = client.post('http://127.0.0.1:8001/api/secure-send', json={**payload,'receiver_fingerprint':'0'*64})
            assert bad.status_code == 400 and 'fingerprint' in bad.text, bad.text
            sent = client.post('http://127.0.0.1:8001/api/secure-send', json=payload)
            assert sent.status_code == 200, sent.text
            result = sent.json()
            inbox = client.get('http://127.0.0.1:8000/api/inbox').json()
            assert inbox[0]['message'] == payload['message'] and inbox[0]['message_id'] == result['message_id']
            image = client.get('http://127.0.0.1:8001' + result['download']).content
            assert image.startswith(b'\x89PNG')
            replay = client.post('http://127.0.0.1:8000/api/receive',content=image,headers={'Content-Type':'image/png'})
            assert replay.status_code == 400 and 'Replay' in replay.text, replay.text
            from PIL import Image
            import io
            im = Image.open(io.BytesIO(image)).convert('RGB')
            pixel = im.getpixel((1,0)); im.putpixel((1,0),(pixel[0]^1,pixel[1],pixel[2]))
            out=io.BytesIO();im.save(out,'PNG')
            tamper = client.post('http://127.0.0.1:8000/api/receive',content=out.getvalue(),headers={'Content-Type':'image/png'})
            assert tamper.status_code == 400, tamper.text
            # A real encrypted-image send uses the same paired identities and separate receiver process.
            import urllib.parse
            q=urllib.parse.urlencode({'receiver_url':'http://127.0.0.1:8000','receiver_fingerprint':rid['exchange_fingerprint'],'filename':'sample.png'})
            source=Image.new('RGB',(48,35))
            source.putdata([((x*7)%256,(x*11)%256,(x*13)%256) for x in range(48*35)])
            src=io.BytesIO();source.save(src,'PNG')
            image_sent=client.post('http://127.0.0.1:8001/api/secure-send-image?'+q,content=src.getvalue(),headers={'Content-Type':'image/png'})
            assert image_sent.status_code == 200, image_sent.text
            ir=image_sent.json();assert ir['kind']=='image' and ir['analysis']['metrics']['npcr_percent']>90
            images=client.get('http://127.0.0.1:8000/api/inbox').json()
            received=next(x for x in images if x['message_id']==ir['message_id'])
            assert received['kind']=='image' and received['sha256']==ir['analysis']['plaintext_sha256']
            decrypted=client.get('http://127.0.0.1:8000'+received['image_url'])
            assert decrypted.status_code==200 and decrypted.content.startswith(b'\x89PNG')
            original=client.get('http://127.0.0.1:8001'+ir['preview_plain']).content
            assert Image.open(io.BytesIO(original)).tobytes()==Image.open(io.BytesIO(decrypted.content)).tobytes()
            envelope=client.get('http://127.0.0.1:8001'+ir['envelope_download']).content
            replay_image=client.post('http://127.0.0.1:8000/api/receive-image',content=envelope,headers={'Content-Type':'application/json'})
            assert replay_image.status_code==400 and 'Replay' in replay_image.text
            changed=__import__('json').loads(envelope);changed['ciphertext']='A'+changed['ciphertext'][1:]
            rejected=client.post('http://127.0.0.1:8000/api/receive-image',json=changed)
            assert rejected.status_code==400 and 'signature' in rejected.text.lower()
            print('PASS: two processes, text and image delivery, RGB recovery, pairing, wrong key, replay, tampering')
        finally:
            for proc in processes:
                proc.terminate()
            for proc in processes:
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired: proc.kill()

if __name__ == '__main__': run()
