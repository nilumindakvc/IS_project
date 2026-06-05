import json
import socket
from diffie_hellaman import DiffieHellman

server_ip = '127.0.0.1'
server_port = 5000
p = 15624
g = 32

#initializing sender
sender = DiffieHellman(p,g)
sender_public_key = sender.generate_key_pair()

#create the connection to the receiver
client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client_socket.connect((server_ip, server_port))

print("connected to receiver")


payload = {
    "type": "dh_init",
    "p": p,
    "g": g,
    "public_key": sender_public_key
}

print(f"sent the payload: {json.dumps(payload)}")

#convert py dictionary to json, then to bytes
client_socket.send(json.dumps(payload).encode())

#getting receiver response
response = json.loads(client_socket.recv(1024).decode())

print(f"receiver response: {response}")
receiver_public_key = response['public_key']


shared_secret = sender.compute_shared_secret(receiver_public_key)
print("Shared secret:", shared_secret)

print("key exchange successful")
client_socket.close()