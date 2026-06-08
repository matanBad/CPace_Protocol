import socket
from cpace_crypto import CPaceEngine


def run_client():
    # Network configurations to connect to the server
    host = '127.0.0.1'
    port = 8080

    # Verification parameters (must match the server exactly)
    password = "my_secret_password"
    client_id = "Alice"
    server_id = "Bob"
    session_id = "session_123"

    # Connect to the remote server via TCP socket
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.connect((host, port))
    print(f"[*] Connected to server at {host}:{port}")

    try:
        # Step 1: Initialize the CPace cryptographic engine on the client side
        engine = CPaceEngine(password, client_id, server_id, session_id)

        # Step 2: Execute MapToGroup to derive the custom dynamic generator
        engine.map_to_group()

        # Step 3: Generate the client's ephemeral public key (Y_a)
        client_public_bytes = engine.generate_ephemeral_keypair()

        # Step 4: Send the client's public key immediately to unblock the server
        client_socket.sendall(client_public_bytes)

        # Step 5: Read the server's responding public key (65 bytes)
        server_public_bytes = client_socket.recv(65)
        if not server_public_bytes:
            raise ConnectionError("Failed to receive server public key.")
        print("[*] Exchanged public keys successfully.")

        # Step 6: Compute the final shared Intermediate Session Key (ISK)
        client_isk = engine.compute_session_key(server_public_bytes)
        print(f"[+] Client Derived Session Key (ISK): {client_isk}")

        # Print client metrics
        print(f"[Metrics] KeyDerivation: {engine.metrics['compute_key_time_ms']:.2f}ms")

    except Exception as e:
        print(f"[-] An error occurred during handshake: {e}")
    finally:
        client_socket.close()


if __name__ == "__main__":
    run_client()