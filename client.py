# client.py
"""
PiSecureChat Client
Connects to a server and starts an encrypted chat.
"""

import socket
import sys
from crypto_helpers import (
    generate_x25519_keypair,
    serialize_pubkey,
    load_pubkey,
    compute_shared_secret,
    encrypt_message,
    decrypt_message,
)

# Configuration ────────────────────────────────────────────────
SERVER_IP = "192.168.1.105"     # ← CHANGE THIS to your server's IP
PORT = 55555
BUFFER_SIZE = 4096

print("Starting PiSecureChat Client...")
print(f"Connecting to {SERVER_IP}:{PORT} ...\n")

# Generate client's key pair
client_priv, client_pub = generate_x25519_keypair()
client_pub_bytes = serialize_pubkey(client_pub)

aes_key = None

try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.connect((SERVER_IP, PORT))

        # 1. Receive server's public key
        server_pub_bytes = client_socket.recv(32)
        if len(server_pub_bytes) != 32:
            print("Invalid server public key length")
            sys.exit(1)

        server_pub = load_pubkey(server_pub_bytes)

        # 2. Send our public key
        client_socket.sendall(client_pub_bytes)

        # 3. Compute shared secret → derive AES key
        aes_key = compute_shared_secret(client_priv, server_pub)
        print("Key exchange successful. Chat ready!\n")

        # Chat loop
        while True:
            message = input("You     →  ")
            if message.lower() in ("quit", "exit", "q"):
                print("Ending chat...")
                break

            encrypted = encrypt_message(message, aes_key)
            client_socket.sendall(encrypted)

            try:
                data = client_socket.recv(BUFFER_SIZE)
                if not data:
                    print("Server disconnected")
                    break

                plaintext = decrypt_message(data, aes_key)
                print(f"Server  →  {plaintext}")

            except Exception as e:
                print(f"Error receiving: {e}")
                break

except ConnectionRefusedError:
    print(f"Could not connect to {SERVER_IP}:{PORT}")
    print("Make sure the server is running and the IP/port are correct.")
except KeyboardInterrupt:
    print("\nClient shutting down...")
except Exception as e:
    print(f"Client error: {e}")
