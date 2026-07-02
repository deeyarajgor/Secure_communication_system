from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "secure_comm.db"

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-me")

# Runtime cryptographic material and message store.
# User accounts are stored in SQLite. Messages are kept in memory for a clean classroom demonstration.
USER_KEYS: Dict[str, dict] = {}
MESSAGES: List[dict] = []
ACTIVITY_LOG: List[dict] = []
DECRYPTED_CACHE: Dict[str, Dict[str, str]] = {}


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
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
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT username, password_hash, display_name, avatar FROM users ORDER BY display_name"
    ).fetchall()
    conn.close()
    return {
        row["username"]: {
            "password_hash": row["password_hash"],
            "display": row["display_name"],
            "avatar": row["avatar"],
        }
        for row in rows
    }


def now() -> str:
    return datetime.now().strftime("%H:%M:%S")


def add_log(event: str, status: str = "success") -> None:
    ACTIVITY_LOG.insert(0, {"time": now(), "event": event, "status": status})
    del ACTIVITY_LOG[60:]


def fingerprint(data: bytes, length: int = 16) -> str:
    digest = hashlib.sha256(data).hexdigest().upper()
    grouped = ":".join(digest[i : i + 2] for i in range(0, length, 2))
    return grouped


def key_bytes(public_key) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def ensure_user_keys() -> None:
    users = fetch_users()
    for removed in set(USER_KEYS) - set(users):
        USER_KEYS.pop(removed, None)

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
    USER_KEYS.clear()
    ensure_user_keys()
    add_log("Fresh X25519 Diffie-Hellman key pairs generated for registered users")


def derive_pair_key(private_key, peer_public_key, sender: str, receiver: str) -> tuple[bytes, bytes]:
    shared_secret = private_key.exchange(peer_public_key)
    pair_label = "|".join(sorted([sender, receiver])).encode("utf-8")
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"secure-communication-console-x25519-aes-gcm-" + pair_label,
    ).derive(shared_secret)
    return shared_secret, aes_key


def current_user() -> str | None:
    return session.get("user")


def require_login():
    if not current_user():
        flash("Please log in first.", "warning")
        return redirect(url_for("login"))
    return None


def parse_recipients(raw_recipients: str, sender: str, users: dict[str, dict]) -> tuple[list[str], list[str]]:
    requested = [item.strip().lower() for item in raw_recipients.replace(";", ",").split(",")]
    requested = [item for item in requested if item]
    recipients = []
    invalid = []
    for username in requested:
        if username == sender or username not in users:
            invalid.append(username)
        elif username not in recipients:
            recipients.append(username)
    return recipients, invalid


def encrypt_for_recipient(sender: str, receiver: str, plaintext: str) -> dict:
    ensure_user_keys()

    sender_public = key_bytes(USER_KEYS[sender]["public_key"])
    receiver_public = key_bytes(USER_KEYS[receiver]["public_key"])

    shared_secret, aes_key = derive_pair_key(
        USER_KEYS[sender]["private_key"],
        USER_KEYS[receiver]["public_key"],
        sender,
        receiver,
    )

    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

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
    if viewer not in (msg["sender"], msg["receiver"]):
        raise PermissionError("Only the sender or intended recipient can decrypt this message.")

    other_user = msg["receiver"] if viewer == msg["sender"] else msg["sender"]
    _, aes_key = derive_pair_key(
        USER_KEYS[viewer]["private_key"],
        USER_KEYS[other_user]["public_key"],
        msg["sender"],
        msg["receiver"],
    )
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(msg["nonce"])
    ciphertext = base64.b64decode(msg["ciphertext"])
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def visible_messages_for(username: str) -> list[dict]:
    cache = DECRYPTED_CACHE.get(username, {})
    visible = []
    for msg in MESSAGES:
        if username in (msg["sender"], msg["receiver"]):
            visible.append({**msg, "decrypted": cache.get(msg["id"])})
    return visible


def find_message(message_id: str) -> dict | None:
    return next((msg for msg in MESSAGES if msg["id"] == message_id), None)


@app.route("/", methods=["GET", "POST"])
def login():
    ensure_user_keys()
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        users = fetch_users()
        if username in users and check_password_hash(users[username]["password_hash"], password):
            session["user"] = username
            DECRYPTED_CACHE.setdefault(username, {})
            add_log(f"{users[username]['display']} authenticated successfully")
            flash(f"Welcome, {users[username]['display']}!", "success")
            return redirect(url_for("dashboard"))
        add_log("Failed login attempt", "danger")
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    ensure_user_keys()
    users = fetch_users()
    user = current_user()
    if user not in users:
        session.clear()
        flash("This account no longer exists. Please log in again.", "warning")
        return redirect(url_for("login"))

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


@app.route("/send", methods=["POST"])
def send():
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    ensure_user_keys()
    users = fetch_users()
    sender = current_user()
    raw_recipients = request.form.get("receivers", "")
    plaintext = request.form.get("message", "").strip()

    recipients, invalid = parse_recipients(raw_recipients, sender, users)

    if not recipients:
        flash("Enter at least one valid recipient username. Separate multiple usernames with commas.", "warning")
        return redirect(url_for("dashboard"))
    if invalid:
        flash(f"Skipped invalid recipient(s): {', '.join(invalid)}", "warning")
    if not plaintext:
        flash("Message cannot be empty.", "warning")
        return redirect(url_for("dashboard"))

    for receiver in recipients:
        MESSAGES.insert(0, encrypt_for_recipient(sender, receiver, plaintext))

    names = ", ".join(users[r]["display"] for r in recipients)
    add_log(f"{users[sender]['display']} completed DH key exchange and AES-GCM encryption for: {names}")
    flash(f"Encrypted message sent to {len(recipients)} recipient(s).", "success")
    return redirect(url_for("dashboard"))


@app.route("/decrypt/<message_id>", methods=["POST"])
def decrypt(message_id: str):
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    ensure_user_keys()
    users = fetch_users()
    viewer = current_user()
    password = request.form.get("password", "")
    msg = find_message(message_id)

    if not msg or viewer not in (msg["sender"], msg["receiver"]):
        add_log("Unauthorised decryption attempt blocked", "danger")
        flash("You are not authorised to decrypt that message.", "danger")
        return redirect(url_for("dashboard"))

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

    DECRYPTED_CACHE.setdefault(viewer, {})[message_id] = plaintext
    add_log(f"{users[viewer]['display']} re-authenticated and manually decrypted a ciphertext message")
    flash("Decryption successful. The plaintext is now visible only in your current session.", "success")
    return redirect(url_for("dashboard"))


@app.route("/reset", methods=["POST"])
def reset():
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
    user = current_user()
    users = fetch_users()
    if user and user in users:
        add_log(f"{users[user]['display']} logged out")
    session.clear()
    flash("You have logged out.", "info")
    return redirect(url_for("login"))


init_db()
reset_user_keys()

if __name__ == "__main__":
    app.run(debug=True)
