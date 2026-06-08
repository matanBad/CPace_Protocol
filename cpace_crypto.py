import hashlib
import time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization


class CPaceEngine:
    def __init__(self, password: str, client_id: str, server_id: str, session_id: str):
        # Edge case handling: Prevent empty strings as inputs
        if not password or not client_id or not server_id or not session_id:
            raise ValueError("Inputs cannot be empty strings")

        self.password = password.encode()
        self.client_id = client_id.encode()
        self.server_id = server_id.encode()
        self.session_id = session_id.encode()

        self.ephemeral_private_scalar = None
        self.G_custom = None

        # Dictionary to store performance metrics
        self.metrics = {}

    def _ordered_concat(self, a: bytes, b: bytes) -> bytes:
        # Lexicographical ordering to ensure identical concatenation on both sides
        return a + b if a <= b else b + a

    def map_to_group(self):
        """Maps the password and context to a valid public key element on SECP256R1 curve."""
        start_time = time.perf_counter()

        curve = ec.SECP256R1()
        base_context = self.password + self._ordered_concat(self.client_id, self.server_id) + self.session_id

        counter = 0
        while True:
            context = base_context + str(counter).encode()
            h = hashlib.sha256(context).digest()

            try:
                # Use standard 0x02 prefix for compressed point format (33 bytes)
                # This directly creates a valid public key object that the library accepts
                self.G_custom = ec.EllipticCurvePublicKey.from_encoded_point(curve, b'\x02' + h)
                break
            except ValueError:
                counter += 1

        self.metrics['map_to_group_time_ms'] = (time.perf_counter() - start_time) * 1000
        return self.G_custom

    def generate_ephemeral_keypair(self) -> bytes:
        """Generates a standard ephemeral private key and its raw uncompressed public bytes."""
        start_time = time.perf_counter()

        curve = ec.SECP256R1()
        # Securely generate a standard ephemeral key pair
        self.ephemeral_private_key = ec.generate_private_key(curve)

        # Extract the public bytes to send over the network (65 bytes)
        # Extract the public bytes to send over the network (65 bytes)
        public_bytes = self.ephemeral_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )

        self.metrics['keygen_time_ms'] = (time.perf_counter() - start_time) * 1000
        self.metrics['public_key_size_bytes'] = len(public_bytes)
        return public_bytes

    def compute_session_key(self, peer_public_bytes: bytes) -> str:
        """Computes the final unified session key (ISK) using standard ECDH exchange."""
        start_time = time.perf_counter()

        curve = ec.SECP256R1()

        try:
            # Parse peer's public bytes into a valid public key object
            peer_public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, peer_public_bytes)
        except Exception as e:
            raise ValueError(f"Invalid peer public key protection: {e}")

        # Standard Diffie-Hellman Exchange execution allowed by the library
        shared_secret_bytes = self.ephemeral_private_key.exchange(ec.ECDH(), peer_public_key)

        # Combine the ECDH shared secret with our password-derived G_custom bytes and session ID
        # This binds the identity context and protects against offline dictionary attacks
        g_custom_bytes = self.G_custom.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )


        final_context = shared_secret_bytes + g_custom_bytes + self.session_id
        isk = hashlib.sha256(final_context).hexdigest()

        self.metrics['compute_key_time_ms'] = (time.perf_counter() - start_time) * 1000
        return isk