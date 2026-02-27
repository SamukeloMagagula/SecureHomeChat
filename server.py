# server.py
"""
PiSecureChat Server
Listens for one client connection and starts an encrypted chat.
"""

import socket
import threading
import sys
from crypto_helpers import (
    generate_x25519_keypair,
    serialize_pubkey,
    load_pubkey,
    compute_shared_secret,
    decrypt_message,
    encrypt_message,
)

# Configuration
HOST = "0.0.0.0"          # Listen on all interfaces
PORT = 55555              # Choose any free port > 1024
BUFFER_SIZE = 4096

print("Starting PiSecureChat Server...")
print("Waiting for a client to connect...\n")

# Generate server's key pair
server_priv, server_pub = generate_x25519_keypair()
server_pub_bytes = serialize_pubkey(server_pub)

aes_key = None


def handle_client(conn: socket.socket, addr):
    global aes_key
    print(f"New connection from {addr}")

    try:
        # 1. Send our public key
        conn.sendall(server_pub_bytes)

        # 2. Receive client's public key
        client_pub_bytes = conn.recv(32)
        if len(client_pub_bytes) != 32:
            print("Invalid public key length from client")
            return

        client_pub = load_pubkey(client_pub_bytes)

        # 3. Compute shared secret → derive AES key
        aes_key = compute_shared_secret(server_priv, client_pub)
        print("Key exchange successful. Chat ready!\n")

        # Chat loop
        while True:
            try:
                data = conn.recv(BUFFER_SIZE)
                if not data:
                    print("Client disconnected")
                    break

                plaintext = decrypt_message(data, aes_key)
                print(f"Client →  {plaintext}")

                # Reply
                reply = input("You     →  ")
                if reply.lower() in ("quit", "exit", "q"):
                    print("Ending chat...")
                    break

                encrypted_reply = encrypt_message(reply, aes_key)
                conn.sendall(encrypted_reply)

            except Exception as e:
                print(f"Error during chat: {e}")
                break

    except Exception as e:
        print(f"Connection error: {e}")
    finally:
        conn.close()
        print(f"Connection with {addr} closed")


# Main server loop
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((HOST, PORT))
    server_socket.listen(1)

    print(f"Server listening on {HOST}:{PORT}")
    print("Press Ctrl+C to stop the server\n")

    try:
        conn, addr = server_socket.accept()
        handle_client(conn, addr)
    except KeyboardInterrupt:
        print("\nServer shutting down...")
    except Exception as e:
        print(f"Server error: {e}")
