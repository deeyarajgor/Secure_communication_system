# Secure Communication Console

A Flask web application that demonstrates secure communication using:

- user authentication from an SQLite database
- X25519 Diffie-Hellman key exchange
- AES-GCM encryption and decryption
- recipient-based encrypted messaging
- manual password re-authentication before decryption

The interface is designed as a cryptography console, not just a chat page. It shows the stages of the process: authentication, Diffie-Hellman shared secret creation, AES encryption, ciphertext storage, and manual decryption.

## Main features

- Login requires typed username and password.
- Users are stored in `secure_comm.db`.
- Users can be added manually with `add_user.py`.
- A sender can send one message to multiple recipients using comma-separated usernames.
- Each recipient gets their own encrypted ciphertext copy.
- Plaintext is not shown in the inbox by default.
- The recipient must re-enter their password before decrypting.
- The app displays fingerprints for public keys, the shared secret, and AES key to show the cryptographic logic without exposing the real keys.

## Run the project

Install dependencies:

```bash
pip install -r requirements.txt
```

Add at least two users:

```bash
python add_user.py
python add_user.py
```

Start the web app:

```bash
python app.py
```

Open the local address shown in the terminal, usually:

```text
http://127.0.0.1:5000
```

## Sending to multiple people

In the recipient field, enter usernames separated by commas:

```text
john, mary, deeya
```

The system will encrypt a separate copy for each recipient.

## Manual decryption flow

1. Log in.
2. Open the encrypted inbox.
3. View the ciphertext.
4. Enter your password again.
5. Click **Decrypt**.
6. The plaintext appears only after successful re-authentication.

## Files

- `app.py` — Flask routes, database access, Diffie-Hellman, AES-GCM, encryption, and decryption logic.
- `add_user.py` — command-line script for manually adding users to SQLite.
- `templates/login.html` — login page.
- `templates/dashboard.html` — secure communication console.
- `static/css/style.css` — interface styling.
- `requirements.txt` — dependencies.

## Academic note

This project is suitable for classroom demonstration. For production use, add HTTPS, CSRF protection, persistent encrypted message storage, stronger session configuration, account lockout, and administrator-only user management.
