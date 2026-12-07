"""Clearly scoped educational measurements; no experiment keys are transmitted."""
import hashlib
import math
import secrets
import time
from io import BytesIO
from PIL import Image, ImageOps
from crypto.ascon_crypto import encrypt_message, decrypt_message
from crypto import ascon
from crypto.signatures import sign_message, verify_signature

IMAGE_SIDE = 128

def digest(data):
    start = time.perf_counter_ns()
    value = hashlib.sha256(data).hexdigest()
    return value, (time.perf_counter_ns() - start) / 1e6

def difference(a, b):
    size = max(len(a), len(b)) * 8
    if not size:
        return {'bit_percent': 0.0, 'byte_percent': 0.0}
    bits = sum((x ^ y).bit_count() for x, y in zip(a, b)) + 8 * abs(len(a) - len(b))
    chars = sum(x != y for x, y in zip(a, b)) + abs(len(a) - len(b))
    return {'bit_percent': round(100 * bits / size, 3), 'byte_percent': round(100 * chars / (size / 8), 3)}

def text_analysis(text, signing_key):
    data = text.encode('utf-8')
    sha, hash_ms = digest(data)
    mutated = bytes([data[0] ^ 1]) + data[1:]
    mutated_sha, _ = digest(mutated)
    # Controlled comparison only: throwaway keys and a fixed nonce, never used for a send.
    key = secrets.token_bytes(16)
    key2 = bytes([key[0] ^ 1]) + key[1:]
    nonce = secrets.token_bytes(16)
    c1 = encrypt_message(text, key, nonce)
    c_plain = ascon.ascon_encrypt(key, nonce, b'COVERTEX', mutated)
    c_key = encrypt_message(text, key2, nonce)
    # For arbitrary UTF-8, compare only a valid changed character for the char metric.
    altered = ('X' if text[0] != 'X' else 'Y') + text[1:]
    c_char = encrypt_message(altered, key, nonce)
    iterations = 20
    enc_times, dec_times = [], []
    for _ in range(iterations):
        fresh = secrets.token_bytes(16)
        start = time.perf_counter_ns(); c = encrypt_message(text, key, fresh)
        enc_times.append((time.perf_counter_ns()-start)/1e6)
        start = time.perf_counter_ns(); recovered = decrypt_message(c, key, fresh)
        dec_times.append((time.perf_counter_ns()-start)/1e6)
        assert recovered == text
    sig_start = time.perf_counter_ns(); signature = sign_message(signing_key, data)
    sign_ms = (time.perf_counter_ns()-sig_start)/1e6
    verify_start = time.perf_counter_ns(); valid = verify_signature(signing_key.public_key(), data, signature)
    verify_ms = (time.perf_counter_ns()-verify_start)/1e6
    samples = []
    for size in (32, 128, 512, 2048):
        sample = ('COVERTEX sample ' * (size // 16 + 1))[:size]
        n = secrets.token_bytes(16)
        st = time.perf_counter_ns(); ct = encrypt_message(sample, key, n); ems = (time.perf_counter_ns()-st)/1e6
        st = time.perf_counter_ns(); decrypt_message(ct, key, n); dms = (time.perf_counter_ns()-st)/1e6
        samples.append({'bytes': size, 'encrypt_ms': round(ems,3), 'decrypt_ms': round(dms,3)})
    return {
        'plaintext': text, 'ciphertext_hex': c1.hex(), 'digest_sha256': sha, 'hash_generation_ms': round(hash_ms,4),
        'hash_mutated_digest': mutated_sha,
        'hash_criteria': {
            'preimage': 'Given a digest, finding an input that produces it is computationally infeasible.',
            'second_preimage': 'Given one input, finding a different input with the same digest is computationally infeasible.',
            'collision': 'Finding any two different inputs with the same digest is computationally infeasible.',
            'demo': 'One input bit was changed; the two shown digests differ. This example does not prove resistance.'},
        'confusion_key_bit': difference(c1, c_key),
        'diffusion_plaintext_bit': difference(c1, c_plain),
        'avalanche_character': difference(c1, c_char),
        'encrypt_ms': round(sum(enc_times)/iterations,4), 'decrypt_ms': round(sum(dec_times)/iterations,4),
        'encrypt_kib_s': round((len(data)/1024)/(sum(enc_times)/iterations/1000),2),
        'decrypt_kib_s': round((len(data)/1024)/(sum(dec_times)/iterations/1000),2),
        'signature_hex': signature.hex(), 'signature_generation_ms': round(sign_ms,4),
        'signature_verification_ms': round(verify_ms,4), 'signature_valid': valid,
        'performance_samples': samples,
        'method_note': 'Confusion and avalanche compare one-bit changes under isolated throwaway keys and a fixed nonce solely for measurement. Those keys are discarded; production messages always use fresh keys/nonces. Bit and byte percentages are measured ciphertext differences, not guarantees.'
    }

def normalize_image(content):
    if len(content) > 2_000_000:
        raise ValueError('Image upload must be under 2 MB')
    with Image.open(BytesIO(content)) as im:
        if im.format not in ('PNG','JPEG','WEBP'):
            raise ValueError('Choose a PNG, JPEG, or WebP image')
        if im.width * im.height > 4_000_000: raise ValueError('Image has too many pixels')
        im = ImageOps.exif_transpose(im)
        rgb = im.convert('RGB')
        source_size = list(rgb.size)
        rgb.thumbnail((IMAGE_SIDE, IMAGE_SIDE), Image.Resampling.LANCZOS)
        canvas = Image.new('RGB', (IMAGE_SIDE, IMAGE_SIDE), (0, 0, 0))
        canvas.paste(rgb, ((IMAGE_SIDE-rgb.width)//2,(IMAGE_SIDE-rgb.height)//2))
        out = BytesIO(); canvas.save(out, format='PNG')
    return canvas.tobytes(), out.getvalue(), source_size

def image_from_rgb(raw):
    if len(raw) != IMAGE_SIDE * IMAGE_SIDE * 3:
        raise ValueError('Unexpected image pixel count')
    out=BytesIO();Image.frombytes('RGB',(IMAGE_SIDE, IMAGE_SIDE),raw).save(out,format='PNG')
    return out.getvalue()

def entropy(raw):
    hist=[0]*256
    for value in raw:hist[value]+=1
    n=len(raw)
    return -sum((c/n)*math.log2(c/n) for c in hist if c)

def correlation(raw):
    width=IMAGE_SIDE*3
    pairs=[(raw[i],raw[i+3]) for i in range(0,len(raw)-3) if i % width < width-3]
    n=len(pairs);mx=sum(a for a,b in pairs)/n;my=sum(b for a,b in pairs)/n
    cov=sum((a-mx)*(b-my) for a,b in pairs)
    vx=sum((a-mx)**2 for a,b in pairs);vy=sum((b-my)**2 for a,b in pairs)
    return cov/math.sqrt(vx*vy) if vx*vy else 0.0

def image_metrics(plain, cipher, cipher_changed, display_cipher=None):
    view = display_cipher if display_cipher is not None else cipher
    n=len(plain)
    mse=sum((a-b)**2 for a,b in zip(plain,view))/n
    npcr=sum(a!=b for a,b in zip(cipher,cipher_changed))/n*100
    uaci=sum(abs(a-b) for a,b in zip(cipher,cipher_changed))/(255*n)*100
    return {'npcr_percent':round(npcr,3), 'uaci_percent':round(uaci,3),
            'entropy_plain_bits':round(entropy(plain),4),'entropy_cipher_bits':round(entropy(view),4),
            'correlation_plain':round(correlation(plain),5),'correlation_cipher':round(correlation(view),5),
            'mse_plain_cipher':round(mse,3),'psnr_plain_cipher_db':round(10*math.log10(255**2/mse),3) if mse else None,
            'comparison_note':'NPCR and UACI compare two ciphertext images after one original pixel bit changes, using the same isolated throwaway key/nonce for this experiment only. Entropy and adjacent-pixel correlation compare original and ciphertext previews. MSE/PSNR compare original to ciphertext preview; low PSNR is expected here. Decrypted RGB pixels are checked for exact equality.'}
