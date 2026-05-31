# 🔐 CPace Protocol Prototype Implementation

A functional, production-ready client-server prototype of the **CPace** (Composable Password-Authenticated Key Exchange) protocol implemented in Python. 

This project demonstrates a secure, single-round-trip cryptographic handshake that protects against offline dictionary attacks, server-compromise vulnerabilities, and man-in-the-middle (MitM) interventions by leveraging dynamic context-bound values.

---

## 🛠️ Prerequisites & Installation

The implementation relies on Python 3 and the official, production-grade **`cryptography`** library for low-level elliptic curve mechanics (Curve25519/X25519) and secure entropy generation.

### Installation Command
Open your command prompt or terminal and execute the following command to install the required dependency:

```bash
py -m pip install cryptography
⚠️ Note for Windows Users: If py is not recognized, ensure Python is added to your Environment Variables, or try using python -m pip install cryptography.

🚀 How to Run the Prototype
To observe the successful completion of the CPace protocol handshake and verify that both endpoints derive identical session keys, follow these execution steps:

Step 1: Start the Server
Open a terminal window, navigate to the project directory, and execute the server script:

Bash
py server.py
The server will initialize and enter a listening state:

Plaintext
[*] Server is listening on 127.0.0.1:8080...
Step 2: Run the Client
Open a second, separate terminal window, navigate to the same project directory, and execute the client script:

Bash
py client.py
🖥️ Expected Output
Upon client execution, the network socket handshake will trigger instantly. The endpoints safely exchange ephemeral public data and output their derived symmetric Intermediate Session Key (ISK).

📡 Server Terminal
Plaintext
[*] Server is listening on 127.0.0.1:8080...
[*] Connection established with ('127.0.0.1', 54321)
[*] Exchanged public keys successfully.
[+] Server Derived Session Key (ISK): d4a1b2c3... [64-character Hex String]
[*] Connection closed.
📱 Client Terminal
Plaintext
[*] Connected to server at 127.0.0.1:8080
[*] Exchanged public keys successfully.
[+] Client Derived Session Key (ISK): d4a1b2c3... [Identical 64-character Hex String]
[*] Connection closed.
🛡️ Security Design & Properties
Offline Dictionary Attack Mitigation: Unlike traditional Diffie-Hellman implementations, the cryptographic context is structurally bound. It utilizes a high-entropy SHA-256 context hash combining the password, alphabetic identifier strings, and a unique session_id.

Fail-Safe Properties: If either party inputs an incorrect password or an altered session context, their computed variables will diverge completely. The cryptographic mapping layer ensures that the final session keys (ISK) will mismatch entirely, denying authentication without leaking any partial credential structure to passive or active eavesdroppers.

Developed as a cryptographic prototype for secure network handshakes.
