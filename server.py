import json
# print("hello world")
import socket
from diffie_hellaman import DiffieHellman

#'0.0.0.0' - listening on all the interfaces
HOST = '0.0.0.0'
PORT = 5000
client_connected = False
c_socket = None
c_address = None

#AF_INET - IPV4 address
#SOCKET_STREAM - TCP connection
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind((HOST, PORT))

#paramter 1 is allowing only one request to be queued
server_socket.listen(1)

print(f"Listening on {HOST}:{PORT}")

while (not client_connected):
    client_sock, client_addr = server_socket.accept()
    c_socket = client_sock
    c_address = client_addr
    client_connected = True
    print(f"Accepted connection from : {client_addr}")

#convert json string to a dictionary
message = json.loads(c_socket.recv(1024).decode())

print(f" received from sender :{message} ")

p = message["p"]
g = message["g"]
sender_public_key = message["public_key"]

receiver = DiffieHellman(p,g)
receiver_public_key = receiver.generate_key_pair()

response = {
    "type": "dh_response",
    "public_key": receiver_public_key
}

print(f" sent to sender :{json.dumps(response)}")

c_socket.send(json.dumps(response).encode())

shared_secret = receiver.compute_shared_secret(sender_public_key)

print("Shared secret:", shared_secret)
print("key exchange successful")

c_socket.close()
server_socket.close()

