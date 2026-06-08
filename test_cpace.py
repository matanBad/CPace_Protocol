import unittest
from cpace_crypto import CPaceEngine


class TestCPaceProtocol(unittest.TestCase):

    def test_successful_handshake(self):
        """Scenario 1: Both parties share identical parameters. Expected: Matching keys."""
        password = "correct_secure_password"
        client_id = "Alice"
        server_id = "Bob"
        session_id = "session_xyz_789"

        # Initialize engines for both sides
        alice_engine = CPaceEngine(password, client_id, server_id, session_id)
        bob_engine = CPaceEngine(password, client_id, server_id, session_id)

        # Execute MapToGroup stage
        alice_engine.map_to_group()
        bob_engine.map_to_group()

        # Ephemeral key generation
        alice_public = alice_engine.generate_ephemeral_keypair()
        bob_public = bob_engine.generate_ephemeral_keypair()

        # Compute final session keys
        alice_isk = alice_engine.compute_session_key(bob_public)
        bob_isk = bob_engine.compute_session_key(alice_public)

        # Verification: Keys must match exactly
        self.assertEqual(alice_isk, bob_isk, "Keys must match for a successful handshake")

    def test_failed_handshake_wrong_password(self):
        """Scenario 2: Attacker uses incorrect password. Expected: Keys completely diverge."""
        correct_password = "correct_secure_password"
        wrong_password = "attacker_guessed_wrong_password"

        client_id = "Alice"
        server_id = "Bob"
        session_id = "session_xyz_789"

        bob_engine = CPaceEngine(correct_password, client_id, server_id, session_id)
        attacker_engine = CPaceEngine(wrong_password, client_id, server_id, session_id)

        bob_engine.map_to_group()
        attacker_engine.map_to_group()

        bob_public = bob_engine.generate_ephemeral_keypair()
        attacker_public = attacker_engine.generate_ephemeral_keypair()

        bob_isk = bob_engine.compute_session_key(attacker_public)
        attacker_isk = attacker_engine.compute_session_key(bob_public)

        # Verification: Keys must not match
        self.assertNotEqual(bob_isk, attacker_isk, "Keys must not match when passwords differ")

    def test_edge_case_empty_inputs(self):
        """Scenario 3: Empty protocol parameters. Expected: Immediate ValueError."""
        with self.assertRaises(ValueError):
            CPaceEngine(password="", client_id="Alice", server_id="Bob", session_id="session_123")

    def test_edge_case_invalid_peer_key(self):
        """Scenario 4: Malformed or Identity Element public keys. Expected: Core rejection."""
        engine = CPaceEngine(password="pass", client_id="Alice", server_id="Bob", session_id="123")
        engine.map_to_group()
        engine.generate_ephemeral_keypair()

        # Simulate a 65-byte zeroed array or malformed key from a malicious peer
        with self.assertRaises(ValueError):
            engine.compute_session_key(b'\x00' * 65)


if __name__ == "__main__":
    unittest.main()