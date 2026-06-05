import json
import socket
from pprint import pprint

from diffie_hellaman import DiffieHellman
from utilities import sender_paload_generator,is_valid
from ecdsa import SigningKey, NIST256p

#sender private and public keys
sender_private_key = SigningKey.generate(curve=NIST256p)
sender_public_key = sender_private_key.verifying_key.to_string()

used_nonces = set()

server_ip = '127.0.0.1'
server_port = 5000

p = 15624
g = 32

#initializing sender
sender = DiffieHellman(p,g)
sender_DH_public_key = sender.generate_key_pair()

#create the connection to the receiver
client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client_socket.connect((server_ip, server_port))
print("connected to receiver")

signature = sender_private_key.sign(str(sender_DH_public_key).encode())
payload = sender_paload_generator(
    p,
    g,
    sender_public_key,
    sender_DH_public_key,
    signature,
    'e23c9b79db353a46e93dcf0915114164')

print("sent the payload")
pprint(json.dumps(payload))
print("\n")

#convert py dictionary to json, then to bytes
client_socket.send(json.dumps(payload).encode())

#getting receiver response
response = json.loads(client_socket.recv(1024).decode())

print("receiver response:")
pprint(response)
print("\n")

if response["success"] and (is_valid(response,used_nonces)):
    receiver_DH_public_key = response["DH_public_key"]

    shared_secret = sender.compute_shared_secret(receiver_DH_public_key)
    print("Shared secret:", shared_secret)

    print("key exchange successful")

else:
    print("key exchange failed")


client_socket.close()