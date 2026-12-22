"""SecureHomeChat — end-to-end encrypted chat for a home network.

Hub relays encrypted frames between paired devices on the LAN. The hub
never sees plaintext: device identity keys authenticate peers, and session
keys are derived end-to-end via X25519.
"""

__version__ = "0.2.0"
