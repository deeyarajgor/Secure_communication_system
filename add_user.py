from __future__ import annotations

import getpass
import sqlite3
from datetime import datetime
from pathlib import Path

from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "secure_comm.db"


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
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


def main() -> None:
    init_db()
    print("Add a new authenticated user")
    username = input("Username: ").strip().lower()
    display_name = input("Display name: ").strip()
    password = getpass.getpass("Password: ")
    confirm = getpass.getpass("Confirm password: ")

    if not username or not display_name or not password:
        print("Username, display name and password are required.")
        return
    if password != confirm:
        print("Passwords do not match.")
        return

    avatar = display_name[:1].upper() if display_name else username[:1].upper()
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, display_name, avatar, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, generate_password_hash(password), display_name, avatar, datetime.now().isoformat(timespec="seconds")),
        )
        conn.commit()
        print(f"User '{username}' added successfully.")
    except sqlite3.IntegrityError:
        print("That username already exists.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
