import time
import secrets

def is_valid(message,used_nonces):
    now = int(time.time())

    # 1. timestamp check
    if abs(now - message["timestamp"]) > 30:
        return False

    # 2. nonce check
    nonce = message["nonce"]
    if nonce in used_nonces:
        return False

    used_nonces.add(nonce)

    return True

def sender_paload_generator(prime,generator,sender_public_key,nonce = secrets.token_hex(16)):
    payload = {
        "type": "dh_init",
        "p": prime,
        "g": generator,
        "public_key": sender_public_key,
        "timestamp": int(time.time()),
        "nonce":nonce ,
    }
    return payload

def receiver_payload_generator(success=False,receiver_public_key=None):
    response = {
        "type": "dh_response",
        "public_key": receiver_public_key,
        "success": success,
    }
    return response