import socket
from cpace_crypto import CPaceEngine


def run_server():
    # Define network parameters for local testing
    host = '127.0.0.1'
    port = 8080

    # EXACT MATCH REQUIRED: These 4 parameters must be identical to the client
    password = "my_secret_password"
    client_id = "Alice"
    server_id = "Bob"
    session_id = "session_123"

    # Initialize the TCP network socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind((host, port))
    server_socket.listen(1)
    print(f"[*] Server is listening on {host}:{port}...")

    # Accept incoming network connection from the client
    conn, addr = server_socket.accept()
    print(f"[*] Connection established with {addr}")

    try:
        # Step 1: Initialize the CPace cryptographic engine on the server side
        engine = CPaceEngine(password, client_id, server_id, session_id)

        # Step 2: Execute MapToGroup to derive the custom dynamic generator
        engine.map_to_group()

        # Step 3: Generate the server's ephemeral public key (Y_b)
        server_public_bytes = engine.generate_ephemeral_keypair()

        # Step 4: Receive the client's 32-byte raw public key from the network
        client_public_bytes = conn.recv(32)
        if not client_public_bytes:
            raise ConnectionError("Failed to receive client public key.")

        # Step 5: Send the server's raw public key back to the client
        conn.sendall(server_public_bytes)
        print("[*] Exchanged public keys successfully.")

        # Step 6: Compute the final shared Intermediate Session Key (ISK)
        server_isk = engine.compute_session_key(client_public_bytes)
        print(f"[+] Server Derived Session Key (ISK): {server_isk}")

    except Exception as e:
        print(f"[-] An error occurred during handshake: {e}")
    finally:
        # Clean up and close network connections safely
        conn.close()
        server_socket.close()
        print("[*] Connection closed.")


if __name__ == '__main__':
    run_server()