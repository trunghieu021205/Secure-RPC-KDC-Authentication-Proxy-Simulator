import hashlib
import hmac
import json
import os
import socket
import threading

from Crypto.Cipher import AES


BLOCK_SIZE = AES.block_size


def _pad(data):
    amount = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([amount]) * amount


def _unpad(data):
    amount = data[-1]
    if amount < 1 or amount > BLOCK_SIZE or data[-amount:] != bytes([amount]) * amount:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-amount]


def _encrypt(key, plaintext):
    iv = os.urandom(BLOCK_SIZE)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(_pad(plaintext))


def _decrypt(key, ciphertext):
    if len(ciphertext) < 2 * BLOCK_SIZE or len(ciphertext) % BLOCK_SIZE:
        raise ValueError("invalid ciphertext length")
    iv, body = ciphertext[:BLOCK_SIZE], ciphertext[BLOCK_SIZE:]
    return _unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(body))


class KDC:
    def __init__(self, client_keys=None, server_keys=None):
        self.client_keys = client_keys or {"client": b"C" * 32}
        self.server_keys = server_keys or {"server": b"S" * 32}
        self._counter = 0

    def issue_ticket(self, client_id, server_id, client_nonce):
        if client_id not in self.client_keys or server_id not in self.server_keys:
            raise ValueError("unknown client or server")
        self._counter += 1
        session_key = os.urandom(32)
        ticket_data = json.dumps({
            "client": client_id,
            "server": server_id,
            "session_key": session_key.hex(),
            "ticket_id": self._counter,
        }).encode("utf-8")
        ticket = _encrypt(self.server_keys[server_id], ticket_data)
        client_data = json.dumps({
            "server": server_id,
            "client_nonce": client_nonce,
            "session_key": session_key.hex(),
            "ticket": ticket.hex(),
        }).encode("utf-8")
        return _encrypt(self.client_keys[client_id], client_data)

    def client_session(self, client_id, expected_nonce, response):
        data = json.loads(_decrypt(self.client_keys[client_id], response).decode("utf-8"))
        if not hmac.compare_digest(str(data["client_nonce"]), str(expected_nonce)):
            raise ValueError("KDC nonce mismatch")
        return bytes.fromhex(data["session_key"]), bytes.fromhex(data["ticket"])

    def server_session(self, server_id, ticket):
        data = json.loads(_decrypt(self.server_keys[server_id], ticket).decode("utf-8"))
        if data["server"] != server_id:
            raise ValueError("ticket is for another server")
        return data["client"], bytes.fromhex(data["session_key"])


class SecureChannel:
    def __init__(self, session_key):
        self.encryption_key = hmac.new(session_key, b"rpc-encryption", hashlib.sha256).digest()[:32]
        self.mac_key = hmac.new(session_key, b"rpc-authentication", hashlib.sha256).digest()
        self.seen_nonces = set()

    def seal(self, payload, nonce):
        ciphertext = _encrypt(self.encryption_key, payload.encode("utf-8"))
        encoded_nonce = str(nonce).encode("utf-8")
        tag = hmac.new(self.mac_key, encoded_nonce + ciphertext, hashlib.sha256).hexdigest()
        return {"nonce": str(nonce), "ciphertext": ciphertext.hex(), "tag": tag}

    def open(self, packet):
        nonce = str(packet["nonce"])
        ciphertext = bytes.fromhex(packet["ciphertext"])
        expected = hmac.new(
            self.mac_key,
            nonce.encode("utf-8") + ciphertext,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, packet["tag"]):
            return {"error": "INTEGRITY_FAILURE"}
        if nonce in self.seen_nonces:
            return {"error": "REPLAY_REJECTED"}
        plaintext = _decrypt(self.encryption_key, ciphertext).decode("utf-8")
        self.seen_nonces.add(nonce)
        return {"result": plaintext}


class SecureRPCServer(threading.Thread):
    def __init__(self, channel):
        super().__init__(daemon=True)
        self.channel = channel
        self.stop_event = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(0.1)
        self.address = self.listener.getsockname()

    def run(self):
        with self.listener:
            while not self.stop_event.is_set():
                try:
                    connection, _ = self.listener.accept()
                except socket.timeout:
                    continue
                with connection:
                    stream = connection.makefile("rwb")
                    try:
                        packet = json.loads(stream.readline().decode("utf-8"))
                        response = self.channel.open(packet)
                    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError):
                        response = {"error": "INVALID_PACKET"}
                    stream.write(json.dumps(response).encode("utf-8") + b"\n")
                    stream.flush()

    def stop(self):
        self.stop_event.set()
        self.join(timeout=1)


def rpc_call(address, packet):
    with socket.create_connection(address, timeout=2) as connection:
        stream = connection.makefile("rwb")
        stream.write(json.dumps(packet).encode("utf-8") + b"\n")
        stream.flush()
        return json.loads(stream.readline().decode("utf-8"))


if __name__ == "__main__":
    kdc = KDC()
    nonce = "client-nonce-01"
    response = kdc.issue_ticket("client", "server", nonce)
    client_key, ticket = kdc.client_session("client", nonce, response)
    _client_id, server_key = kdc.server_session("server", ticket)
    server = SecureRPCServer(SecureChannel(server_key))
    server.start()
    try:
        request = SecureChannel(client_key).seal("GET /balance", "rpc-nonce-01")
        print("authenticated RPC:", rpc_call(server.address, request))
    finally:
        server.stop()
