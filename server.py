import json
import socket
from diffie_hellaman import DiffieHellman
from utilities import is_valid,receiver_payload_generator

#'0.0.0.0' - listening on all the interfaces
HOST = '0.0.0.0'
PORT = 5000
client_connected = False
used_nonces = set()


#AF_INET - IPV4 address
#SOCKET_STREAM - TCP connection
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind((HOST, PORT))

#paramter 5 is allowing only one request to be queued
server_socket.listen(5)

print(f"Listening on {HOST}:{PORT}")

while (True):
    client_sock, client_addr = server_socket.accept()
    client_connected = True
    print(f"Accepted connection from : {client_addr}")

    #convert json string to a dictionary
    message = json.loads(client_sock.recv(1024).decode())

    print(f" received from sender :{message} ")

    if(is_valid(message,used_nonces)):

        p = message["p"]
        g = message["g"]
        sender_public_key = message["public_key"]

        receiver = DiffieHellman(p,g)
        receiver_public_key = receiver.generate_key_pair()

        response = receiver_payload_generator(True,receiver_public_key)
        print(f" sent to sender :{json.dumps(response)}")

        client_sock.send(json.dumps(response).encode())

        shared_secret = receiver.compute_shared_secret(sender_public_key)

        print("Shared secret:", shared_secret)
        print("key exchange successful")
        print("*************************")
        client_sock.close()
    else:
        response = receiver_payload_generator()
        print(f" sent to sender :{json.dumps(response)}")
        client_sock.send(json.dumps(response).encode())
        print("key exchange failed")
        print("*************************")
        client_sock.close()






