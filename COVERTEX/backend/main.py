"""Run locally on each laptop. Receiver exposes port 8000 to its LAN."""
import ipaddress
import re
import json
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

import protocol as p

app = FastAPI(title='COVERTEX', version='1.0')


def local(request):
    if request.client and request.client.host not in ('127.0.0.1', '::1', 'testclient'):
        raise HTTPException(403, 'Open this action from the same laptop')


def peer_url(value):
    value = value.strip().rstrip('/')
    url = urlsplit(value)
    host = url.hostname or ''
    if url.username or url.password or url.path or url.query or url.fragment:
        raise ValueError('Enter only the receiver base URL, without a path')
    if url.scheme == 'https' and url.port in (None, 443) and re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+\.ts\.net', host):
        return value  # Tailscale Serve HTTPS address, verified again by pinned identity
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError('Use a private LAN IP on port 8000 or a Tailscale Serve HTTPS URL') from None
    if url.scheme != 'http' or url.port != 8000 or not (addr.is_private or addr.is_loopback):
        raise ValueError('Use http://<receiver-private-IP>:8000 or a Tailscale Serve HTTPS URL')
    return value


def request_peer(url, method='GET', body=None, content_type='image/png'):
    req = urllib.request.Request(url, data=body, method=method,
        headers={'Content-Type': content_type} if body else {})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=12) as response:
            return json.load(response)
    except urllib.error.HTTPError as ex:
        try:
            detail = json.load(ex).get('detail', str(ex))
        except Exception:
            detail = str(ex)
        raise ValueError(f'Receiver rejected request: {detail}') from None
    except (urllib.error.URLError, TimeoutError) as ex:
        raise ValueError(f'Cannot reach receiver. Check IP, same network, server and firewall: {ex}') from None


class Pair(BaseModel):
    fingerprint: str = Field(min_length=64, max_length=64)


class Send(BaseModel):
    message: str = Field(min_length=1, max_length=5000)
    receiver_url: str
    receiver_fingerprint: str = Field(min_length=64, max_length=64)


@app.get('/')
def health():
    return {'project': 'COVERTEX', 'status': 'running'}


@app.get('/api/identity')
def identity():
    return {'exchange_public_key': p.EXCHANGE_PEM, 'exchange_fingerprint': p.EXCHANGE_FP,
            'signing_public_key': p.SIGN_PEM, 'signing_fingerprint': p.SIGN_FP}


@app.get('/api/settings')
def settings(request: Request):
    local(request)
    return {'trusted_sender': p.setting('trusted_sender'), 'sender_fingerprint': p.SIGN_FP,
            'receiver_fingerprint': p.EXCHANGE_FP}


@app.post('/api/trust-sender')
def trust_sender(value: Pair, request: Request):
    local(request)
    try:
        int(value.fingerprint, 16)
    except ValueError:
        raise HTTPException(400, 'Fingerprint must be 64 hexadecimal characters') from None
    p.set_setting('trusted_sender', value.fingerprint.lower())
    return {'success': True, 'trusted_sender': value.fingerprint.lower()}


@app.post('/api/secure-send')
def send(value: Send, request: Request):
    local(request)
    if not value.message.strip():
        raise HTTPException(400, 'Message cannot be empty')
    try:
        url = peer_url(value.receiver_url)
        peer = request_peer(url + '/api/identity')
        mid, image = p.build_image(value.message, peer, value.receiver_fingerprint.lower())
        try:
            ack = request_peer(url + '/api/receive', 'POST', image.read_bytes())
            p.verify_ack(ack, mid, peer)
        except Exception:
            p.log_event(mid, 'delivery_unconfirmed')
            raise
        p.log_event(mid, 'acknowledged')
        from metrics import text_analysis
        analysis = text_analysis(value.message, p.SIGNING)
        from crypto.steganography import extract_data
        actual = json.loads(extract_data(str(image)))
        analysis['transport_signature_hex'] = actual['signature']
        analysis['ciphertext_hex'] = actual['ciphertext']
        return {'success': True, 'kind':'text', 'message_id': mid, 'status': 'received_verified_decrypted', 'download': f'/api/download-stego/{mid}', 'analysis': analysis}
    except (ValueError, KeyError, TypeError, OSError) as ex:
        raise HTTPException(400, str(ex)) from None


@app.post('/api/secure-send-image')
async def send_image(request: Request, receiver_url: str, receiver_fingerprint: str, filename: str = 'uploaded_image'):
    local(request)
    content = await request.body()
    if not content or len(content) > 2_000_000:
        raise HTTPException(413, 'Choose an image under 2 MB')
    try:
        url=peer_url(receiver_url)
        peer=request_peer(url + '/api/identity')
        mid, envelope, analysis=p.build_image_message(content,filename,peer,receiver_fingerprint.lower())
        try:
            ack=request_peer(url+'/api/receive-image','POST',envelope,'application/json')
            p.verify_ack(ack,mid,peer)
            if ack.get('kind')!='image' or ack.get('sha256')!=analysis['plaintext_sha256']:
                raise ValueError('Receiver image digest does not match')
        except Exception:
            p.log_event(mid,'image_delivery_unconfirmed')
            raise
        p.log_event(mid,'image_acknowledged')
        analysis['decrypt_ms']=ack['decrypt_ms']
        analysis['decrypt_kib_s']=ack['decrypt_kib_s']
        analysis['signature_verification_ms']=ack['signature_verification_ms']
        analysis['signature_verification']='Receiver verified sender signature; sender verified signed acknowledgement'
        return {'success':True,'kind':'image','message_id':mid,'status':'received_verified_decrypted',
                'analysis':analysis,'preview_plain':f'/api/image/{mid}/plain',
                'preview_cipher':f'/api/image/{mid}/cipher','envelope_download':f'/api/image/{mid}/envelope'}
    except (ValueError, KeyError, TypeError, OSError) as ex:
        raise HTTPException(400,str(ex)) from None


@app.post('/api/receive-image')
async def receive_image_api(request: Request):
    if request.headers.get('content-type','').split(';')[0]!='application/json':
        raise HTTPException(415,'Expected application/json')
    data=await request.body()
    try:
        return p.receive_image_message(data)
    except Exception as ex:
        p.log_event(None,'image_receive_rejected')
        raise HTTPException(400,f'Image rejected: {ex}') from None


@app.get('/api/image/{message_id}/{kind}')
def image_file(message_id: str, kind: str, request: Request):
    local(request)
    if len(message_id)!=32 or any(c not in '0123456789abcdef' for c in message_id):
        raise HTTPException(404)
    suffixes={'plain':'_plain.png','cipher':'_cipher.png','received':'_received.png','envelope':'_envelope.json'}
    if kind not in suffixes: raise HTTPException(404)
    path=p.STATE/(message_id+suffixes[kind])
    if not path.is_file(): raise HTTPException(404)
    return FileResponse(path,media_type='application/json' if kind=='envelope' else 'image/png',
                        filename=f'covortex_{message_id}_{kind}'+('.json' if kind=='envelope' else '.png'))


@app.post('/api/receive')
async def receive(request: Request):
    if request.headers.get('content-type', '').split(';')[0] != 'image/png':
        raise HTTPException(415, 'Expected image/png')
    data = await request.body()
    if not data or len(data) > p.MAX_IMAGE:
        raise HTTPException(413, 'Image is empty or exceeds 3 MB')
    with tempfile.NamedTemporaryFile(dir=p.STATE, suffix='.png', delete=False) as file:
        path = Path(file.name)
        file.write(data)
    try:
        return p.receive_image(str(path))
    except Exception as ex:
        p.log_event(None, 'receive_rejected')
        raise HTTPException(400, f'Image rejected: {ex}') from None
    finally:
        path.unlink(missing_ok=True)


@app.post('/api/analyze-pcap')
async def analyze_pcap(request: Request):
    local(request)
    if int(request.headers.get('content-length','0') or 0)>15_000_000:
        raise HTTPException(413,'Capture exceeds 15 MB')
    content=await request.body()
    if not content or len(content)>15_000_000:
        raise HTTPException(413,'Capture is empty or exceeds 15 MB')
    with tempfile.NamedTemporaryFile(dir=p.STATE,suffix='.pcapng',delete=False) as file:
        path=Path(file.name);file.write(content)
    try:
        from pcap_analysis import parse_capture
        return parse_capture(path,p.STATE/'capture.sqlite')
    except ValueError as ex:
        raise HTTPException(400,str(ex)) from None
    finally:
        path.unlink(missing_ok=True)


@app.get('/api/inbox')
def inbox(request: Request):
    local(request)
    with p.db() as con:
        rows = con.execute('SELECT id, received_at, sender_fp, plaintext FROM messages ORDER BY received_at DESC LIMIT 50').fetchall()
    items=[{'kind':'text','message_id':a,'received_at':b,'sender_fingerprint':c,'message':d} for a,b,c,d in rows]
    with p.image_db() as con:
        images=con.execute('SELECT id,received_at,sender_fp,filename,sha256,decrypt_ms FROM image_messages ORDER BY received_at DESC LIMIT 50').fetchall()
    items += [{'kind':'image','message_id':a,'received_at':b,'sender_fingerprint':c,
               'filename':d,'sha256':e,'decrypt_ms':f,'image_url':f'/api/image/{a}/received'} for a,b,c,d,e,f in images]
    return sorted(items,key=lambda x:x['received_at'],reverse=True)[:50]


@app.get('/api/activity')
def activity(request: Request):
    local(request)
    with p.db() as con:
        rows = con.execute('SELECT at, message_id, event FROM events ORDER BY id DESC LIMIT 50').fetchall()
    return [{'at': a, 'message_id': b, 'event': c} for a,b,c in rows]


@app.get('/api/download-stego/{message_id}')
def download(message_id: str, request: Request):
    local(request)
    if len(message_id) != 32 or any(c not in '0123456789abcdef' for c in message_id):
        raise HTTPException(404)
    image = p.STATE / (message_id + '.png')
    if not image.is_file():
        raise HTTPException(404)
    return FileResponse(image, media_type='image/png', filename=f'covortex_{message_id}.png')
