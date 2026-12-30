import threading
import time

from secure_rpc import KDC, SecureChannel, SecureRPCServer, rpc_call


def test_kdc_ticket_and_authenticated_socket_rpc():
    kdc = KDC()
    response = kdc.issue_ticket("client", "server", "nonce-1")
    client_key, ticket = kdc.client_session("client", "nonce-1", response)
    client_id, server_key = kdc.server_session("server", ticket)
    assert client_id == "client"
    assert client_key == server_key

    server = SecureRPCServer(SecureChannel(server_key))
    server.start()
    try:
        packet = SecureChannel(client_key).seal("GET /balance", "rpc-1")
        for _ in range(50):
            try:
                assert rpc_call(server.address, packet) == {"result": "GET /balance"}
                break
            except ConnectionRefusedError:
                time.sleep(0.01)
        else:
            raise AssertionError("secure RPC server did not start")
    finally:
        server.stop()


def test_replayed_nonce_and_tampered_packet_are_rejected():
    channel = SecureChannel(b"K" * 32)
    packet = channel.seal("payload", "unique-nonce")
    assert channel.open(packet) == {"result": "payload"}
    assert channel.open(packet) == {"error": "REPLAY_REJECTED"}

    other_channel = SecureChannel(b"K" * 32)
    altered = channel.seal("secret", "tamper-nonce")
    altered["ciphertext"] = ("00" if altered["ciphertext"][:2] != "00" else "ff") + altered["ciphertext"][2:]
    assert other_channel.open(altered) == {"error": "INTEGRITY_FAILURE"}


def test_kdc_rejects_bad_client_nonce():
    kdc = KDC()
    response = kdc.issue_ticket("client", "server", "expected")
    try:
        kdc.client_session("client", "different", response)
    except ValueError as error:
        assert "nonce mismatch" in str(error)
    else:
        raise AssertionError("KDC nonce mismatch was accepted")
