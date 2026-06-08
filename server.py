import socket
from cpace_crypto import CPaceEngine


def run_server():
    # Network configurations for local testing
    host = '127.0.0.1'
    port = 8080

    # Verification parameters (must match the client exactly)
    password = "my_secret_password"
    client_id = "Alice"
    server_id = "Bob"
    session_id = "session_123"

    # Set up TCP server socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind((host, port))
    server_socket.listen(1)
    print(f"[*] Server is listening on {host}:{port}...")

    conn, addr = server_socket.accept()
    print(f"[*] Connection established with {addr}")

    try:
        # Step 1: Initialize the CPace cryptographic engine on the server side
        engine = CPaceEngine(password, client_id, server_id, session_id)

        # Step 2: Execute MapToGroup to derive the custom dynamic generator
        engine.map_to_group()

        # Step 3: Generate the server's ephemeral public key (Y_b)
        server_public_bytes = engine.generate_ephemeral_keypair()

        # Step 4: Receive the client's public key FIRST (65 bytes)
        client_public_bytes = conn.recv(65)
        if not client_public_bytes:
            raise ConnectionError("Failed to receive client public key.")

        # Step 5: Send the server's public key back AFTER receiving
        conn.sendall(server_public_bytes)
        print("[*] Exchanged public keys successfully.")

        # Step 6: Compute the final shared Intermediate Session Key (ISK)
        server_isk = engine.compute_session_key(client_public_bytes)
        print(f"[+] Server Derived Session Key (ISK): {server_isk}")

        # Print performance metrics
        print(f"[Metrics] MapToGroup: {engine.metrics['map_to_group_time_ms']:.2f}ms, "
              f"KeyGen: {engine.metrics['keygen_time_ms']:.2f}ms, "
              f"Key Size: {engine.metrics['public_key_size_bytes']} bytes")

    except Exception as e:
        print(f"[-] An error occurred during handshake: {e}")
    finally:
        conn.close()
        server_socket.close()


if __name__ == "__main__":
    run_server()