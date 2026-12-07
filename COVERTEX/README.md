# COVERTEX — complete two-laptop lab demonstration

This is a group-of-two information security prototype. Both laptops run the same source. Your laptop is the **sender**; your teammate's is the **receiver**. A successful text transfer hides an encrypted, signed report inside a carrier PNG. A successful image transfer encrypts image **RGB pixel bytes**, sends a signed ciphertext envelope, verifies it on the receiver, reconstructs the processed image, and returns a signed acknowledgement. The **Security analysis** and **Network and Wireshark** tabs gather the lab evidence in one place.

## What the requirements look like in the app

| Requirement | Where to demonstrate it |
| --- | --- |
| Confidentiality, integrity, authentication | Send text and image; show ciphertext, receiver inbox, signed acknowledgement, fingerprint pairing, and rejected tampering/replay. |
| Text plaintext and ciphertext | Send a report; Security analysis shows both and the actual transport ciphertext in the stego PNG. |
| Text confusion, diffusion, avalanche | Security analysis: changed ciphertext bit and byte percentages for controlled key, plaintext bit, and character changes. 50% bit and 100% byte are comparison targets, **not** formal pass/fail guarantees. |
| Text encryption/decryption time and speed, graphs | Security analysis: average timings and KiB/s, plus encryption and decryption time bars at 32, 128, 512, and 2048 bytes. |
| SHA-256 digest, time, three criteria | Security analysis: digest, measured generation time, changed-input digest, and definitions of preimage, second preimage, and collision resistance. One changed-input trial cannot prove the three properties. |
| ECDSA signature, storage, generation/verification time | Security analysis shows signatures and timings. The transmitted text PNG/image JSON envelope contains the transport signature; local saved envelopes are under `backend/state`. |
| Image original RGB, encrypted pixels, decrypted pixels | Send image → Security analysis: original and ciphertext pixel views; Receiver inbox: reconstructed and encrypted pixel views. Download the signed JSON envelope for the actual ciphertext bytes. |
| NPCR, UACI, entropy, correlation, PSNR, MSE | Security analysis after image send. NPCR/UACI compare two cipher images from a one-bit input change using a **throwaway** fixed key/nonce only for the experiment. Entropy and horizontal adjacent-pixel correlation characterize previews. MSE/PSNR compare original to ciphertext pixels, so low PSNR is expected. |
| Image encryption/decryption time or speed and graphs | Security analysis: real-send encryption time and receiver-reported decryption time, KiB/s, and time bars. |
| Complete GUI and graphical analysis | Send, Receiver inbox, Security analysis, Network and Wireshark, Pair devices, Activity. Charts are generated from the current run/capture. |

Images are normalized to a **128 × 128 RGB canvas** before encryption (aspect ratio preserved, black padding). Maximum upload is 2 MB and 4 million source pixels. The receiver's PNG must match this **processed canvas**, not the original full-resolution upload. The encrypted pixel image is a visualization of ciphertext bytes; the actual transmitted format is a signed JSON envelope containing Base64 ciphertext and an authentication tag. Text uses PNG steganography; image transfer does not hide the image envelope in another PNG.

## Install on both Windows laptops once

1. Extract this ZIP to a normal folder such as `Documents\COVERTEX`. Use the same new ZIP on **both** laptops. Install Python 3.11+ and a compatible Node.js version (20.19+ or 22.12+). Run commands in **PowerShell**, not inside a Python prompt.
2. Open PowerShell in `COVERTEX\backend`:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

3. Open another PowerShell in `COVERTEX\frontend`:

   ```powershell
   npm ci
   ```

If upgrading an existing working installation, copy the new source on **each** laptop but preserve that laptop's own `backend\state` folder. It holds that laptop's identity keys, pairing setting and inbox. Never transfer or merge `state` between laptops. The ZIP deliberately does not contain it. Restart old server and Vite windows after copying.

## Launch using the Tailscale connection that already worked

The receiver needs **three** running terminals; the sender needs **two**. Each command stays running in its own window, except `tailscale serve`.

| Laptop | Folder | PowerShell command | Purpose |
| --- | --- | --- | --- |
| Receiver | `COVERTEX\backend` | `.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000` | Local API, inbox, identity keys and analysis. |
| Receiver | `COVERTEX\backend` | `.\.venv\Scripts\python.exe -m uvicorn receiver_edge:app --host 127.0.0.1 --port 8002` | Restricted receiving endpoint for Tailscale Serve. |
| Receiver | `COVERTEX\frontend` | `npm run dev` | Receiver GUI at `http://127.0.0.1:5173`. |
| Sender | `COVERTEX\backend` | `.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000` | Sender's local API and encryption. |
| Sender | `COVERTEX\frontend` | `npm run dev` | Sender GUI at `http://127.0.0.1:5173`. |

On the **receiver**, in a separate Administrator PowerShell, run:

```powershell
tailscale status
tailscale serve --bg 8002
tailscale serve status
```

Both devices must appear in the **same tailnet's Machines list** and in `tailscale status`. The Serve URL is the receiver's `https://...ts.net` base URL. On the sender, visit `https://<receiver-name>.<tailnet>.ts.net/api/identity` to test reachability, but enter only the **base URL** (without `/api/identity` or `/docs`) in the app's Receiver URL. Your earlier working URL was `https://laptop-51losg3l.tail763337.ts.net`; confirm it is still the URL shown by `tailscale serve status` before reusing it. Do not paste an old `tailf56014` URL.

### Pair and send

1. Open **Pair devices** on both laptops. Sender gives her the **sender fingerprint**. Receiver puts it into **Trusted sender fingerprint** and clicks **Pair sender**. Receiver gives sender her **receiver fingerprint**. Compare these via an independent trusted channel or in person; the fingerprint display does not itself prove the connection.
2. Sender enters the receiver's HTTPS base URL and receiver fingerprint in **Send**. Select **Text report**, fill the fields, and send. Wait for the green verified/decrypted acknowledgement; confirm the same message ID and plaintext in her **Receiver inbox**. Sender can download the transmitted stego PNG.
3. Sender selects **Encrypted image**, picks a small sample PNG/JPEG/WebP, and sends. Wait for a **new** image acknowledgement. Sender opens **Security analysis** for original/cipher pixel views, metrics and graphs, and downloads the signed ciphertext envelope. Receiver refreshes **Receiver inbox** to see and download the reconstructed 128 × 128 image and inspect the ciphertext pixels. Compare the SHA-256 digest and message ID. This image transfer has been tested between independent local processes, but you still need to run this new version on your two real laptops.
4. Show rejection behavior with a deliberately wrong receiver fingerprint, and show the successful **Activity** record. Keep sample data non-sensitive.

## One coherent Wireshark demonstration

Use a **fresh capture from this run**. The simplest inspectable point is the receiver's local Tailscale Serve → receiver-edge hop, because Serve forwards to `127.0.0.1:8002`. It is a real received network message after Tailscale transport, although the capture on loopback is after the tunnel termination.

1. On the receiver, install Wireshark with **Npcap loopback capture support** and **TShark**. Start capture on **Npcap Loopback Adapter**. Generate a test by opening `http://127.0.0.1:8002/api/identity` locally; if no packets appear, find the loopback interface that carries that request.
2. While recording, sender sends **one text report and one encrypted image**. Confirm both acknowledgements and both entries in the receiver inbox. Stop capture.
3. In Wireshark use display filter `tcp.port == 8002`. If Wireshark dissects HTTP, further isolate posts with `http.request.uri contains "/api/receive"` (matches `/api/receive` and `/api/receive-image`). Inspect payload: text transport is a carrier PNG; image transport is JSON with Base64 ciphertext, metadata and signature. The image's original RGB bytes should not appear as plaintext in that receiver-edge POST. Packet bytes, addresses, sizes and timing remain observable. The encrypted image preview and original PNG are **local analysis assets**, not what Wireshark sees as a PNG POST.
4. Save the receiver capture as `demo_capture.pcapng`. In the receiver GUI **Network and Wireshark**, upload this file to generate protocol/endpoints charts and store packet metadata in `backend\state\capture.sqlite`. Or, from the receiver `backend` PowerShell:

   ```powershell
   .\.venv\Scripts\python.exe pcap_to_sqlite.py demo_capture.pcapng
   ```

5. If you also capture the receiver's Tailscale or Wi-Fi interface, label it **outer tunnel traffic**. It may show WireGuard or relay traffic instead of port 8002 or plaintext HTTP. Do not apply the `tcp.port == 8002` filter to that outer capture and conclude there was no transfer. The sender's own browser → localhost backend request contains user input and is **outside** the encrypted inter-device transport claim.

For presentation, place the sender acknowledgement, matching receiver inbox, Security analysis image pixels and graphs, the `8002` capture, and the SQLite/protocol chart side by side. State the interface and capture time. A generic earlier PCAP is not evidence of this run.

## Verification and scope

With backend requirements installed, optionally install test-only `httpx` and run `python test_two_devices.py` from `COVERTEX\backend`. It launches two independent local servers and checks text/image delivery, exact processed RGB recovery, wrong receiver fingerprint, replay and tamper rejection. From `frontend`, run `npm run lint` and `npm run build`. Those automated checks are local; the new image mode and a new Wireshark capture still require a live test on your two laptops.

The receiver-edge process exposes only identity and receiving routes through Tailscale Serve; local inbox, pairing, analysis and file downloads remain loopback-only on the main backend. Keys and received plaintext in `backend\state` are unencrypted at rest; protect both laptops and use sample records. A verified acknowledgement confirms software decryption, not human reading. Fingerprint comparison must occur out of band. The five-minute freshness check requires reasonably synchronized clocks. Tailscale may relay traffic, so do not claim a direct Wi-Fi path unless measured. To stop serving, run `tailscale serve off` on the receiver.
