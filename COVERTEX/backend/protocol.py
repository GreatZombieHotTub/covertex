"""COVERTEX two-device demo protocol. Public fingerprints require an out-of-band check."""
import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto.ascon_crypto import encrypt_message, decrypt_message
from crypto.signatures import sign_message, verify_signature
from crypto.steganography import embed_data, extract_data

BASE = Path(__file__).resolve().parent
STATE = Path(os.environ.get('COVERTEX_STATE_DIR', str(BASE / 'state'))).resolve()
STATE.mkdir(parents=True, exist_ok=True)
MAX_AGE = 300
MAX_IMAGE = 3_000_000


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode('ascii')


def fingerprint(pem):
    key = serialization.load_pem_public_key(pem.encode('ascii'))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('Expected a P-256 public key')
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def key(name):
    path = STATE / (name + '.pem')
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    private = ec.generate_private_key(ec.SECP256R1())
    data = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as file:
        file.write(data)
    return private


SIGNING = key('identity_signing')
EXCHANGE = key('receiver_exchange')
SIGN_PEM = public_pem(SIGNING.public_key())
EXCHANGE_PEM = public_pem(EXCHANGE.public_key())
SIGN_FP = fingerprint(SIGN_PEM)
EXCHANGE_FP = hashlib.sha256((EXCHANGE_PEM + SIGN_PEM).encode('ascii')).hexdigest()


def db():
    con = sqlite3.connect(STATE / 'inbox.sqlite', timeout=10)
    con.execute('CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, received_at INTEGER NOT NULL, sender_fp TEXT NOT NULL, plaintext TEXT NOT NULL)')
    con.execute('CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, message_id TEXT, event TEXT NOT NULL)')
    con.execute('CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)')
    con.commit()
    return con


def setting(name):
    with db() as con:
        row = con.execute('SELECT value FROM settings WHERE name=?', (name,)).fetchone()
        return row[0] if row else None


def set_setting(name, value):
    with db() as con:
        con.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', (name, value))


def log_event(message_id, event):
    with db() as con:
        con.execute('INSERT INTO events(at, message_id, event) VALUES(?,?,?)', (int(time.time()), message_id, event))


def derive(private, peer_pem, salt, message_id, receiver_fp):
    peer = serialization.load_pem_public_key(peer_pem.encode('ascii'))
    fingerprint(peer_pem)
    shared = private.exchange(ec.ECDH(), peer)
    return HKDF(algorithm=hashes.SHA256(), length=16, salt=bytes.fromhex(salt),
                info=b'COVERTEX-v1|' + message_id.encode() + b'|' + receiver_fp.encode()).derive(shared)


def build_image(message, peer, expected_fp):
    peer_pem = peer['exchange_public_key']
    if hashlib.sha256((peer_pem + peer['signing_public_key']).encode('ascii')).hexdigest() != expected_fp or peer['exchange_fingerprint'] != expected_fp:
        raise ValueError('Receiver fingerprint does not match. Check it on the receiver laptop.')
    fingerprint(peer_pem)
    if fingerprint(peer['signing_public_key']) != peer['signing_fingerprint']:
        raise ValueError('Invalid receiver signing identity')
    eph = ec.generate_private_key(ec.SECP256R1())
    mid = secrets.token_hex(16)
    salt = secrets.token_hex(16)
    session = derive(eph, peer_pem, salt, mid, expected_fp)
    nonce = secrets.token_bytes(16)
    envelope = {
        'version': 1, 'message_id': mid, 'timestamp': int(time.time()),
        'receiver_fingerprint': expected_fp, 'sender_public_key': SIGN_PEM,
        'sender_exchange_key': public_pem(eph.public_key()), 'salt': salt,
        'nonce': nonce.hex(), 'ciphertext': encrypt_message(message, session, nonce).hex(),
    }
    envelope['signature'] = sign_message(SIGNING, canonical(envelope)).hex()
    image = STATE / (mid + '.png')
    embed_data(str(BASE / 'carrier.png'), canonical(envelope), str(image))
    return mid, image


def receive_image(path):
    envelope = json.loads(extract_data(path))
    required = {'version', 'message_id', 'timestamp', 'receiver_fingerprint', 'sender_public_key',
                'sender_exchange_key', 'salt', 'nonce', 'ciphertext', 'signature'}
    if set(envelope) != required or envelope['version'] != 1:
        raise ValueError('Malformed envelope')
    mid = envelope['message_id']
    if not isinstance(mid, str) or len(mid) != 32 or any(c not in '0123456789abcdef' for c in mid):
        raise ValueError('Invalid message ID')
    if envelope['receiver_fingerprint'] != EXCHANGE_FP:
        raise ValueError('Message addressed to another receiver')
    if type(envelope['timestamp']) is not int or abs(int(time.time()) - envelope['timestamp']) > MAX_AGE:
        raise ValueError('Message expired or device clocks differ by more than five minutes')
    sender_fp = fingerprint(envelope['sender_public_key'])
    if sender_fp != setting('trusted_sender'):
        raise ValueError('Sender is not paired with this receiver')
    sig = bytes.fromhex(envelope['signature'])
    signed = {k: v for k, v in envelope.items() if k != 'signature'}
    sender = serialization.load_pem_public_key(envelope['sender_public_key'].encode('ascii'))
    if not verify_signature(sender, canonical(signed), sig):
        raise ValueError('Invalid sender signature')
    with db() as con:
        if con.execute('SELECT 1 FROM messages WHERE id=?', (mid,)).fetchone():
            raise ValueError('Replay: message was already received')
    nonce = bytes.fromhex(envelope['nonce'])
    ciphertext = bytes.fromhex(envelope['ciphertext'])
    if len(nonce) != 16 or len(bytes.fromhex(envelope['salt'])) != 16:
        raise ValueError('Invalid nonce or salt')
    session = derive(EXCHANGE, envelope['sender_exchange_key'], envelope['salt'], mid, EXCHANGE_FP)
    plaintext = decrypt_message(ciphertext, session, nonce)
    with db() as con:
        try:
            con.execute('INSERT INTO messages VALUES (?,?,?,?)', (mid, int(time.time()), sender_fp, plaintext))
            con.execute('INSERT INTO events(at,message_id,event) VALUES(?,?,?)', (int(time.time()), mid, 'verified_decrypted'))
        except sqlite3.IntegrityError:
            raise ValueError('Replay: message was already received') from None
    ack = {'message_id': mid, 'status': 'received_verified_decrypted', 'receiver_fingerprint': EXCHANGE_FP}
    ack['signature'] = sign_message(SIGNING, canonical(ack)).hex()
    return ack


def verify_ack(ack, mid, peer):
    if ack.get('message_id') != mid or ack.get('status') != 'received_verified_decrypted' or ack.get('receiver_fingerprint') != peer['exchange_fingerprint']:
        raise ValueError('Invalid delivery acknowledgement')
    signed = {k: v for k, v in ack.items() if k != 'signature'}
    pub = serialization.load_pem_public_key(peer['signing_public_key'].encode('ascii'))
    if not verify_signature(pub, canonical(signed), bytes.fromhex(ack['signature'])):
        raise ValueError('Invalid acknowledgement signature')

# Image messages travel as signed JSON containing encrypted RGB pixels. Text messages
# retain the original steganographic PNG transport for the covert-text demonstration.
def image_db():
    con = db()
    con.execute('CREATE TABLE IF NOT EXISTS image_messages (id TEXT PRIMARY KEY, received_at INTEGER NOT NULL, sender_fp TEXT NOT NULL, filename TEXT NOT NULL, sha256 TEXT NOT NULL, decrypt_ms REAL NOT NULL)')
    con.commit()
    return con


def build_image_message(image_bytes, filename, peer, expected_fp):
    import base64
    from crypto import ascon
    from metrics import normalize_image, image_from_rgb, image_metrics, IMAGE_SIDE
    peer_pem = peer['exchange_public_key']
    if hashlib.sha256((peer_pem + peer['signing_public_key']).encode('ascii')).hexdigest() != expected_fp or peer['exchange_fingerprint'] != expected_fp:
        raise ValueError('Receiver fingerprint does not match. Check it on the receiver laptop.')
    fingerprint(peer_pem)
    if fingerprint(peer['signing_public_key']) != peer['signing_fingerprint']:
        raise ValueError('Invalid receiver signing identity')
    raw, original_png, source_size = normalize_image(image_bytes)
    eph = ec.generate_private_key(ec.SECP256R1())
    mid = secrets.token_hex(16); salt = secrets.token_hex(16); nonce = secrets.token_bytes(16)
    session = derive(eph, peer_pem, salt, mid, expected_fp)
    start = time.perf_counter_ns()
    ciphertext = ascon.ascon_encrypt(session, nonce, b'COVERTEX-IMAGE-v1', raw)
    encrypt_ms = (time.perf_counter_ns()-start)/1e6
    # A separate controlled comparison key is discarded immediately afterward.
    analysis_key = secrets.token_bytes(16); analysis_nonce = secrets.token_bytes(16)
    alternate = bytearray(raw); alternate[0] ^= 1
    c1 = ascon.ascon_encrypt(analysis_key, analysis_nonce, b'COVERTEX-IMAGE-v1', raw)
    c2 = ascon.ascon_encrypt(analysis_key, analysis_nonce, b'COVERTEX-IMAGE-v1', bytes(alternate))
    ciphertext_preview = ciphertext[:len(raw)]
    metrics = image_metrics(raw, c1[:len(raw)], c2[:len(raw)], ciphertext_preview)
    (STATE / f'{mid}_plain.png').write_bytes(original_png)
    (STATE / f'{mid}_cipher.png').write_bytes(image_from_rgb(ciphertext_preview))
    envelope = {'version':2,'kind':'image','message_id':mid,'timestamp':int(time.time()),
                'receiver_fingerprint':expected_fp,'sender_public_key':SIGN_PEM,
                'sender_exchange_key':public_pem(eph.public_key()),'salt':salt,
                'nonce':nonce.hex(),'ciphertext':base64.b64encode(ciphertext).decode('ascii'),
                'width':IMAGE_SIDE,'height':IMAGE_SIDE,'filename':Path(filename).name[:100]}
    start=time.perf_counter_ns();envelope['signature']=sign_message(SIGNING,canonical(envelope)).hex()
    sign_ms=(time.perf_counter_ns()-start)/1e6
    (STATE / f'{mid}_envelope.json').write_bytes(canonical(envelope))
    hash_start=time.perf_counter_ns();sha=hashlib.sha256(raw).hexdigest();hash_ms=(time.perf_counter_ns()-hash_start)/1e6
    analysis={'source_dimensions':source_size,'processed_dimensions':[IMAGE_SIDE,IMAGE_SIDE],
              'plaintext_sha256':sha,'hash_generation_ms':round(hash_ms,4),
              'ciphertext_preview_hex':ciphertext.hex()[:256],
              'encrypt_ms':round(encrypt_ms,4),'encrypt_kib_s':round((len(raw)/1024)/(encrypt_ms/1000),2),
              'signature_hex':envelope['signature'],'signature_generation_ms':round(sign_ms,4),
              'metrics':metrics}
    return mid, canonical(envelope), analysis


def receive_image_message(data):
    import base64
    from crypto import ascon
    from metrics import image_from_rgb, IMAGE_SIDE
    if len(data)>MAX_IMAGE: raise ValueError('Image envelope exceeds 3 MB')
    envelope=json.loads(data)
    required={'version','kind','message_id','timestamp','receiver_fingerprint','sender_public_key',
              'sender_exchange_key','salt','nonce','ciphertext','width','height','filename','signature'}
    if not isinstance(envelope,dict) or set(envelope)!=required or envelope['version']!=2 or envelope['kind']!='image':
        raise ValueError('Malformed image envelope')
    mid=envelope['message_id']
    if not isinstance(mid,str) or len(mid)!=32 or any(c not in '0123456789abcdef' for c in mid):raise ValueError('Invalid message ID')
    if envelope['receiver_fingerprint']!=EXCHANGE_FP:raise ValueError('Message addressed to another receiver')
    if type(envelope['timestamp']) is not int or abs(int(time.time())-envelope['timestamp'])>MAX_AGE:
        raise ValueError('Message expired or device clocks differ by more than five minutes')
    if envelope['width']!=IMAGE_SIDE or envelope['height']!=IMAGE_SIDE:raise ValueError('Unsupported image dimensions')
    sender_fp=fingerprint(envelope['sender_public_key'])
    if sender_fp!=setting('trusted_sender'):raise ValueError('Sender is not paired with this receiver')
    signed={k:v for k,v in envelope.items() if k!='signature'}
    sender=serialization.load_pem_public_key(envelope['sender_public_key'].encode('ascii'))
    verify_start=time.perf_counter_ns()
    signature_valid=verify_signature(sender,canonical(signed),bytes.fromhex(envelope['signature']))
    verify_ms=(time.perf_counter_ns()-verify_start)/1e6
    if not signature_valid: raise ValueError('Invalid sender signature')
    with image_db() as con:
        if con.execute('SELECT 1 FROM image_messages WHERE id=?',(mid,)).fetchone() or con.execute('SELECT 1 FROM messages WHERE id=?',(mid,)).fetchone():
            raise ValueError('Replay: message was already received')
    nonce=bytes.fromhex(envelope['nonce'])
    cipher=base64.b64decode(envelope['ciphertext'],validate=True)
    if len(nonce)!=16 or len(bytes.fromhex(envelope['salt']))!=16 or len(cipher)!=IMAGE_SIDE*IMAGE_SIDE*3+16:
        raise ValueError('Invalid image payload')
    session=derive(EXCHANGE,envelope['sender_exchange_key'],envelope['salt'],mid,EXCHANGE_FP)
    start=time.perf_counter_ns()
    raw=ascon.ascon_decrypt(session,nonce,b'COVERTEX-IMAGE-v1',cipher)
    decrypt_ms=(time.perf_counter_ns()-start)/1e6
    if raw is None:raise ValueError('Image authentication failed')
    png=image_from_rgb(raw)
    sha=hashlib.sha256(raw).hexdigest()
    path=STATE/f'{mid}_received.png'
    path.write_bytes(png)
    (STATE/f'{mid}_cipher.png').write_bytes(image_from_rgb(cipher[:len(raw)]))
    with image_db() as con:
        try:
            con.execute('INSERT INTO image_messages VALUES (?,?,?,?,?,?)',(mid,int(time.time()),sender_fp,envelope['filename'],sha,decrypt_ms))
            con.execute('INSERT INTO events(at,message_id,event) VALUES(?,?,?)',(int(time.time()),mid,'image_verified_decrypted'))
        except sqlite3.IntegrityError:
            path.unlink(missing_ok=True)
            raise ValueError('Replay: message was already received') from None
    ack={'message_id':mid,'status':'received_verified_decrypted','receiver_fingerprint':EXCHANGE_FP,
         'kind':'image','sha256':sha,'decrypt_ms':round(decrypt_ms,4),
         'decrypt_kib_s':round((len(raw)/1024)/(decrypt_ms/1000),2),
         'signature_verification_ms':round(verify_ms,4)}
    ack['signature']=sign_message(SIGNING,canonical(ack)).hex()
    return ack
