import json
import time
import socket
from diffie_hellaman import DiffieHellman
from utilities import sender_paload_generator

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

payload = sender_paload_generator(p,g,sender_public_key,'e23c9b79db353a46e93dcf0915114164')
print(f"sent the payload: {json.dumps(payload)}")

#convert py dictionary to json, then to bytes
client_socket.send(json.dumps(payload).encode())

#getting receiver response
response = json.loads(client_socket.recv(1024).decode())


print(f"receiver response: {response}")

if response["success"]:
    receiver_public_key = response["public_key"]

    shared_secret = sender.compute_shared_secret(receiver_public_key)
    print("Shared secret:", shared_secret)

    print("key exchange successful")

else:
    print("key exchange failed")


client_socket.close()