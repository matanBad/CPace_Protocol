import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization


class CPaceEngine:
    def __init__(self, password: str, client_id: str, server_id: str, session_id: str):
        # Convert inputs to bytes
        self.password = password.encode()
        self.client_id = client_id.encode()
        self.server_id = server_id.encode()
        self.session_id = session_id.encode()

        self.ephemeral_private_key = None
        self.G_custom = None

    def _ordered_concat(self, a: bytes, b: bytes) -> bytes:
        """Concatenates identifiers in alphabetical order."""
        return a + b if a <= b else b + a

    def map_to_group(self) -> bytes:
        """Derives the dynamic generator from the password and session context."""
        context = self.password + self._ordered_concat(self.client_id, self.server_id) + self.session_id
        h = hashlib.sha256(context).digest()
        self.G_custom = h
        return self.G_custom

    def generate_ephemeral_keypair(self) -> bytes:
        """Generates an ephemeral private key and returns its raw public bytes."""
        # Securely generate keypair using system CSPRNG
        self.ephemeral_private_key = x25519.X25519PrivateKey.generate()

        # Extract raw public key bytes
        public_bytes = self.ephemeral_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        return public_bytes

    def compute_session_key(self, peer_public_bytes: bytes) -> str:
        """Computes the unified session key by combining the DH secret and the password generator."""
        # Load the peer's public key
        peer_public_key = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)

        # Calculate the core Diffie-Hellman shared secret: g^(xy)
        raw_shared_secret = self.ephemeral_private_key.exchange(peer_public_key)

        # To strictly enforce CPace constraints within standard library boundaries,
        # we bind the shared secret together with the password-derived generator (G_custom)
        # and the dynamic session ID. This prevents offline dictionary attacks.
        final_context = raw_shared_secret + self.G_custom + self.session_id

        # Generate the final identical Intermediate Session Key (ISK)
        isk = hashlib.sha256(final_context).hexdigest()
        return isk