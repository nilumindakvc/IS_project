import time
import secrets
from ecdsa import VerifyingKey,NIST256p

def is_valid(message,used_nonces):
    now = int(time.time())

    # 1. timestamp check
    if abs(now - message["timestamp"]) > 30:
        print("Message expired")
        return False

    # 2. nonce check
    nonce = message["nonce"]
    if nonce in used_nonces:
        print("Message already used")
        return False


    public_key = message["public_key"]

    public_key_verification_obj= VerifyingKey.from_string(
        bytes.fromhex(public_key),
        curve=NIST256p
    )

    # signature check
    if not public_key_verification_obj.verify(bytes.fromhex(message["signature"]),str(message["DH_public_key"]).encode()):
        print("Message signature verification failed")
        return False

    used_nonces.add(nonce)

    return True



def sender_paload_generator(prime,generator,sender_public_key,
                            sender_DH_public_key,signature,
                            nonce = secrets.token_hex(16)):
    payload = {
        "type": "dh_init",
        "p": prime,
        "g": generator,
        "DH_public_key": sender_DH_public_key,
        "signature": signature.hex(),
        "public_key": sender_public_key.hex(),
        "public_key_CAs_certificate":"***CA's certificate***",
        "timestamp": int(time.time()),
        "nonce":nonce ,
    }
    return payload

def receiver_payload_generator_on_success(receiver_public_key=None,signature=None,success=False,
                               receiver_DH_public_key=None,nonce = secrets.token_hex(16)):
    response = {
        "type": "dh_response",
        "DH_public_key": receiver_DH_public_key,
        "signature": signature.hex(),
        "public_key": receiver_public_key.hex(),
        "public_key_CAs_certificate": "***CA's certificate***",
        "success": success,
        "timestamp": int(time.time()),
        "nonce": nonce,
    }
    return response

def receiver_payload_generator_on_faliure(success=False):
    response = {
        "type": "dh_response",
        "success": success,
    }
    return response
