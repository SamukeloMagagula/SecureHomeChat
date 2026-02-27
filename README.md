# SecureChat-Pi-Hybrid-Cryptography-on-Resource-Constrained-Devices
End-to-end encrypted chat between two Raspberry Pi devices (or Pi + laptop) using Python sockets, X25519 key exchange, and AES-GCM. Demonstrates secure communication on resource-constrained hardware.

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Overview
This project implements a simple, secure, real-time text chat application that runs on Raspberry Pi (or any Python-capable machine). It uses:
- **X25519** (Curve25519) for secure key exchange
- **AES-GCM** for authenticated encryption of messages
- Python `cryptography` library + standard sockets

Messages are encrypted end-to-end — network sniffers see only ciphertext.

Perfect for honours-level demonstration of cryptography on resource-constrained hardware.

## Features
- Hybrid cryptography (asymmetric key exchange + symmetric bulk encryption)
- Console-based (easy over SSH)
- Local network only (Wi-Fi/Ethernet)
- Performance-friendly on Pi 3/4/5

## Requirements
- Python 3.8+
- `pip install cryptography`

## Quick Start
1. Clone repo: `git clone https://github.com/yourusername/pi-secure-chat.git`
2. On Pi #1 (server): `python server.py`
3. On Pi #2 / laptop (client): edit `SERVER_IP` in `client.py` then `python client.py`
4. Type messages — enjoy secure chat!

See `server.py` and `client.py` for full code.

## Project Context
Part of an honours research project evaluating cryptographic algorithm performance (AES, ECC, RSA) on Raspberry Pi using Python. This application serves as the practical demo.

## License
MIT License
