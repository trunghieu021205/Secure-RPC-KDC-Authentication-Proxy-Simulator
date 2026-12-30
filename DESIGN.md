# Secure RPC and KDC

The KDC issues a Needham-Schroeder-style ticket bound to a client nonce. The ticket is encrypted for the server; the client decrypts its response and the server independently validates the ticket. RPC messages travel over TCP and use AES-256-CBC with PKCS#7 padding plus HMAC-SHA256 over nonce and ciphertext. The server verifies integrity before decryption and rejects reused nonces.

Install dependencies with `python -m pip install -r requirements.txt`; run the trace with `python secure_rpc.py` and tests with `python -m pytest -q`.
