from __future__ import annotations

# Standard library imports are used for encoding, hashing, random values, database access, unique message IDs, timestamps, and file paths.
import base64
import hashlib
import os
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List

# Flask imports handle the web application routes and alert messages shown to the user.
from flask import Flask, flash, redirect, render_template, request, session, url_for

# Werkzeug is used to safely verify hashed passwords stored in the database.
from werkzeug.security import check_password_hash

# X25519 is used for Diffie-Hellman key exchange.
# HKDF derives a strong AES key from the shared secret.
# AESGCM encrypts and decrypts messages securely.
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# APPLICATION CONFIGURATION
# BASE_DIR points to the folder containing this file.
# DB_PATH points to the SQLite database used to store registered users.
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "secure_comm.db"

# Create the Flask application instance.
app = Flask(__name__)

# Secret key is used by Flask to protect session cookies.
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-me")



# RUNTIME STORAGE
# USER_KEYS stores each user's temporary X25519 Diffie-Hellman key pair.
# MESSAGES stores encrypted messages in memory for this classroom-style system.
# ACTIVITY_LOG stores recent system events shown on the dashboard.
# DECRYPTED_CACHE stores plaintext only for the logged-in user's current session after successful password re-authentication and manual decryption.
USER_KEYS: Dict[str, dict] = {}
MESSAGES: List[dict] = []
ACTIVITY_LOG: List[dict] = []
DECRYPTED_CACHE: Dict[str, Dict[str, str]] = {}


# DATABASE FUNCTIONS
def get_db_connection() -> sqlite3.Connection:
    """Open a connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)

    # Row factory allows database rows to be accessed like dictionaries, for example row["username"] instead of row[0].
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the users table if it does not already exist."""
    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            avatar TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def fetch_users() -> dict[str, dict]:
    """Fetch all registered users from the database."""
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT username, password_hash, display_name, avatar FROM users ORDER BY display_name"
    ).fetchall()
    conn.close()

    # Convert the database rows into a dictionary keyed by username, makes it easier to check login details and recipient usernames.
    return {
        row["username"]: {
            "password_hash": row["password_hash"],
            "display": row["display_name"],
            "avatar": row["avatar"],
        }
        for row in rows
    }


# UTILITY FUNCTIONS
def now() -> str:
    """Return the current time as HH:MM:SS for logs and message timestamps."""
    return datetime.now().strftime("%H:%M:%S")


def add_log(event: str, status: str = "success") -> None:
    """Add an event to the dashboard activity log."""
    ACTIVITY_LOG.insert(0, {"time": now(), "event": event, "status": status})

    # Keep only the latest 60 events so the dashboard does not grow endlessly.
    del ACTIVITY_LOG[60:]


def fingerprint(data: bytes, length: int = 16) -> str:
    """Create a short readable fingerprint from key material."""
    digest = hashlib.sha256(data).hexdigest().upper()

    # Format the fingerprint in pairs, for example: AB:12:CD:34.
    grouped = ":".join(digest[i : i + 2] for i in range(0, length, 2))
    return grouped


def key_bytes(public_key) -> bytes:
    """Convert an X25519 public key into raw bytes."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


# DIFFIE-HELLMAN KEY MANAGEMENT
def ensure_user_keys() -> None:
    """Ensure every registered user has a runtime X25519 key pair."""
    users = fetch_users()

    # Remove key pairs for users that no longer exist in the database.
    for removed in set(USER_KEYS) - set(users):
        USER_KEYS.pop(removed, None)

    # Generate a private/public key pair for each registered user (These keys are used for Diffie-Hellman shared secret generation)
    for username in users:
        if username not in USER_KEYS:
            private_key = x25519.X25519PrivateKey.generate()
            public_key = private_key.public_key()
            USER_KEYS[username] = {
                "private_key": private_key,
                "public_key": public_key,
                "public_fingerprint": fingerprint(key_bytes(public_key)),
            }


def reset_user_keys() -> None:
    """Clear and regenerate Diffie-Hellman keys for all registered users."""
    USER_KEYS.clear()
    ensure_user_keys()
    add_log("Fresh X25519 Diffie-Hellman key pairs generated for registered users")


def derive_pair_key(private_key, peer_public_key, sender: str, receiver: str) -> tuple[bytes, bytes]:
    """Derive a shared secret and AES key between two users."""
    # Diffie-Hellman exchange:
    # The user's private key is combined with the other user's public key.
    # Both sides can compute the same shared secret without sending it directly.
    shared_secret = private_key.exchange(peer_public_key)

    # The sender/receiver label makes the derived key specific to this pair of users.
    pair_label = "|".join(sorted([sender, receiver])).encode("utf-8")

    # HKDF turns the raw shared secret into a strong 256-bit AES key.
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"secure-communication-console-x25519-aes-gcm-" + pair_label,
    ).derive(shared_secret)

    return shared_secret, aes_key


# SESSION AND ACCESS CONTROL
def current_user() -> str | None:
    """Return the username stored in the current Flask session."""
    return session.get("user")


def require_login():
    """Redirect unauthenticated users back to the login page."""
    if not current_user():
        flash("Please log in first.", "warning")
        return redirect(url_for("login"))
    return None


# MESSAGE HELPER FUNCTIONS
def parse_recipients(raw_recipients: str, sender: str, users: dict[str, dict]) -> tuple[list[str], list[str]]:
    """Validate and clean a comma-separated recipient list."""
    # Allow commas or semicolons between usernames.
    requested = [item.strip().lower() for item in raw_recipients.replace(";", ",").split(",")]
    requested = [item for item in requested if item]

    recipients = []
    invalid = []

    # A valid recipient must exist in the database, must not be the sender, and must not be duplicated in the final recipient list.
    for username in requested:
        if username == sender or username not in users:
            invalid.append(username)
        elif username not in recipients:
            recipients.append(username)

    return recipients, invalid


def encrypt_for_recipient(sender: str, receiver: str, plaintext: str) -> dict:
    """Encrypt one plaintext message for one recipient."""
    ensure_user_keys()

    # Store public key fingerprints so the interface can show that public keys were used in the Diffie-Hellman process without exposing private keys.
    sender_public = key_bytes(USER_KEYS[sender]["public_key"])
    receiver_public = key_bytes(USER_KEYS[receiver]["public_key"])

    # Derive the shared secret and AES key using the sender's private key and the receiver's public key.
    shared_secret, aes_key = derive_pair_key(
        USER_KEYS[sender]["private_key"],
        USER_KEYS[receiver]["public_key"],
        sender,
        receiver,
    )

    # Encrypt the plaintext using AES-GCM. A new randomly generated number is generated for each encrypted message.
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

    # Return a message record containing ciphertext and cryptographic metadata.
    # The plaintext is not stored in the message list.
    return {
        "id": uuid.uuid4().hex,
        "time": now(),
        "sender": sender,
        "receiver": receiver,
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "sender_public_fp": fingerprint(sender_public),
        "receiver_public_fp": fingerprint(receiver_public),
        "shared_key_fp": fingerprint(shared_secret),
        "aes_key_fp": fingerprint(aes_key),
        "dh_steps": [
            "Sender authenticated successfully",
            "Sender X25519 private/public key pair available",
            "Recipient public key loaded",
            "Diffie-Hellman shared secret computed locally",
            "AES-GCM session key derived from shared secret",
            "Plaintext encrypted into ciphertext for this recipient",
        ],
    }


def decrypt_message_for_user(viewer: str, msg: dict) -> str:
    """Decrypt a message for an authorised sender or recipient."""
    # Only the sender or the intended recipient can decrypt the message.
    if viewer not in (msg["sender"], msg["receiver"]):
        raise PermissionError("Only the sender or intended recipient can decrypt this message.")

    # Work out the other participant in the secure communication pair.
    other_user = msg["receiver"] if viewer == msg["sender"] else msg["sender"]

    # The viewer derives the same AES key using their private key and the
    # other user's public key
    # the shared key is computed, not transmitted
    _, aes_key = derive_pair_key(
        USER_KEYS[viewer]["private_key"],
        USER_KEYS[other_user]["public_key"],
        msg["sender"],
        msg["receiver"],
    )

    # Decode the stored nonce and ciphertext, then decrypt with AES-GCM.
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(msg["nonce"])
    ciphertext = base64.b64decode(msg["ciphertext"])
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def visible_messages_for(username: str) -> list[dict]:
    """Return messages visible to a specific user."""
    cache = DECRYPTED_CACHE.get(username, {})
    visible = []

    # A message is visible if the user is either the sender or the recipient.
    # Plaintext is included only if that user already decrypted it in this session.
    for msg in MESSAGES:
        if username in (msg["sender"], msg["receiver"]):
            visible.append({**msg, "decrypted": cache.get(msg["id"])})

    return visible


def find_message(message_id: str) -> dict | None:
    """Find an encrypted message by its unique ID."""
    return next((msg for msg in MESSAGES if msg["id"] == message_id), None)


# ROUTES: AUTHENTICATION
@app.route("/", methods=["GET", "POST"])
def login():
    """Handle login form display and user authentication."""
    ensure_user_keys()

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        users = fetch_users()

        # Verify that the username exists and the entered password matches
        # the stored password hash.
        if username in users and check_password_hash(users[username]["password_hash"], password):
            session["user"] = username
            DECRYPTED_CACHE.setdefault(username, {})
            add_log(f"{users[username]['display']} authenticated successfully")
            flash(f"Welcome, {users[username]['display']}!", "success")
            return redirect(url_for("dashboard"))

        # Failed login attempts are logged for demonstration purposes.
        add_log("Failed login attempt", "danger")
        flash("Invalid username or password.", "danger")

    return render_template("login.html")


# ROUTES: DASHBOARD
@app.route("/dashboard")
def dashboard():
    """Display the secure communication dashboard for the logged-in user."""
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    ensure_user_keys()
    users = fetch_users()
    user = current_user()

    # If a user was removed from the database while logged in, clear the session.
    if user not in users:
        session.clear()
        flash("This account no longer exists. Please log in again.", "warning")
        return redirect(url_for("login"))

    # Only messages involving the logged-in user are shown.
    messages = visible_messages_for(user)

    return render_template(
        "dashboard.html",
        user=user,
        users=users,
        messages=messages,
        logs=ACTIVITY_LOG,
        public_key_fp=USER_KEYS[user]["public_fingerprint"],
        registered_count=len(users),
        message_count=len(messages),
    )


# ROUTES: SENDING AND ENCRYPTION
@app.route("/send", methods=["POST"])
def send():
    """Encrypt and send a message to one or more recipients."""
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    ensure_user_keys()
    users = fetch_users()
    sender = current_user()
    raw_recipients = request.form.get("receivers", "")
    plaintext = request.form.get("message", "").strip()

    # Validate the recipients entered by the sender.
    recipients, invalid = parse_recipients(raw_recipients, sender, users)

    if not recipients:
        flash("Enter at least one valid recipient username. Separate multiple usernames with commas.", "warning")
        return redirect(url_for("dashboard"))

    if invalid:
        flash(f"Skipped invalid recipient(s): {', '.join(invalid)}", "warning")

    if not plaintext:
        flash("Message cannot be empty.", "warning")
        return redirect(url_for("dashboard"))

    # For multiple recipients, the same plaintext is encrypted separately for each recipient using that recipient's Diffie-Hellman-derived AES key.
    for receiver in recipients:
        MESSAGES.insert(0, encrypt_for_recipient(sender, receiver, plaintext))

    names = ", ".join(users[r]["display"] for r in recipients)
    add_log(f"{users[sender]['display']} completed DH key exchange and AES-GCM encryption for: {names}")
    flash(f"Encrypted message sent to {len(recipients)} recipient(s).", "success")
    return redirect(url_for("dashboard"))


# ROUTES: MANUAL DECRYPTION
@app.route("/decrypt/<message_id>", methods=["POST"])
def decrypt(message_id: str):
    """Manually decrypt a ciphertext message after password re-authentication."""
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    ensure_user_keys()
    users = fetch_users()
    viewer = current_user()
    password = request.form.get("password", "")
    msg = find_message(message_id)

    # Block access if the message does not exist or the current user is not the sender/recipient of that message.
    if not msg or viewer not in (msg["sender"], msg["receiver"]):
        add_log("Unauthorised decryption attempt blocked", "danger")
        flash("You are not authorised to decrypt that message.", "danger")
        return redirect(url_for("dashboard"))

    # Require the logged-in user to enter their password again before decryption. This clearly demonstrates authentication before decryption.
    if not check_password_hash(users[viewer]["password_hash"], password):
        add_log(f"{users[viewer]['display']} failed re-authentication before decryption", "danger")
        flash("Decryption denied. Password re-authentication failed.", "danger")
        return redirect(url_for("dashboard"))

    try:
        plaintext = decrypt_message_for_user(viewer, msg)
    except Exception:
        add_log(f"{users[viewer]['display']} could not decrypt message {message_id[:8]}", "danger")
        flash("Unable to decrypt with the current Diffie-Hellman/AES key material.", "danger")
        return redirect(url_for("dashboard"))

    # Store decrypted plaintext only in the current user's session cache. The original message record remains ciphertext-only.
    DECRYPTED_CACHE.setdefault(viewer, {})[message_id] = plaintext
    add_log(f"{users[viewer]['display']} re-authenticated and manually decrypted a ciphertext message")
    flash("Decryption successful. The plaintext is now visible only in your current session.", "success")
    return redirect(url_for("dashboard"))


# ROUTES: RESET AND LOGOUT
@app.route("/reset", methods=["POST"])
def reset():
    """Clear runtime messages and generate fresh Diffie-Hellman key pairs."""
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    MESSAGES.clear()
    DECRYPTED_CACHE.clear()
    ACTIVITY_LOG.clear()
    reset_user_keys()
    flash("Messages cleared and fresh Diffie-Hellman keys generated.", "info")
    return redirect(url_for("dashboard"))


@app.route("/logout")
def logout():
    """Log out the current user and clear their Flask session."""
    user = current_user()
    users = fetch_users()

    if user and user in users:
        add_log(f"{users[user]['display']} logged out")

    session.clear()
    flash("You have logged out.", "info")
    return redirect(url_for("login"))



# APPLICATION STARTUP
# Ensure the users database exists and generate initial Diffie-Hellman keys before the Flask application starts accepting requests.
init_db()
reset_user_keys()

# Run the Flask development server when this file is executed directly.
if __name__ == "__main__":
    app.run(debug=True)
