"""Creates and seeds lab.db from scratch. Run directly or imported by app.py."""
import hashlib
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab.db")


def seed():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)  # fresh DB every startup, so you can break things freely

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE users (
            id       INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            pw_md5   TEXT NOT NULL,
            role     TEXT NOT NULL,
            email    TEXT NOT NULL
        )""")
    # Column order matters: the first 5 columns stay (id, username, password, pw_md5, role)
    # so the SQLi login template keeps working. `email` is appended for the CSRF lab.
    # `password` is PLAINTEXT (target for the SQLi labs).
    # `pw_md5` is an UNSALTED MD5 hash of the same password (target for the auth labs:
    #   crack it, and see why fast unsalted hashing is a bug). admin's password is a
    #   deliberately weak, crackable one.
    users = [
        ("admin", "iloveyou", "admin", "admin@shop.test"),   # weak password on purpose
        ("alice", "alice123", "user", "alice@shop.test"),
        ("bob", "hunter2", "user", "bob@shop.test"),
    ]
    cur.executemany(
        "INSERT INTO users (username, password, pw_md5, role, email) VALUES (?, ?, ?, ?, ?)",
        [(u, p, hashlib.md5(p.encode()).hexdigest(), r, e) for u, p, r, e in users],
    )

    cur.execute("""
        CREATE TABLE secrets (
            id    INTEGER PRIMARY KEY,
            name  TEXT NOT NULL,
            value TEXT NOT NULL
        )""")
    cur.executemany(
        "INSERT INTO secrets (name, value) VALUES (?, ?)",
        [
            ("flag", "FLAG{un10n_s3l3ct_ftw_7c2e91}"),
            ("api_key", "sk_live_not_a_real_key_000000"),
        ],
    )

    cur.execute("""
        CREATE TABLE parts (
            id          INTEGER PRIMARY KEY,
            name        TEXT NOT NULL,
            price       REAL NOT NULL,
            description TEXT NOT NULL
        )""")
    cur.executemany(
        "INSERT INTO parts (name, price, description) VALUES (?, ?, ?)",
        [
            ("USB-C Cable", 9.99, "Braided 1m USB-C to USB-C, 100W charging."),
            ("Wireless Mouse", 24.50, "Silent-click 2.4GHz wireless mouse."),
            ("Mechanical Keyboard", 79.95, "Hot-swappable 75% keyboard, brown switches."),
            ("27\" Monitor", 199.00, "27-inch 1440p IPS display, 144Hz."),
            ("Webcam 1080p", 39.90, "Full-HD webcam with privacy shutter."),
            ("Noise-Cancelling Headphones", 149.00, "Over-ear ANC headphones, 30h battery."),
            ("USB Hub", 22.40, "7-port powered USB 3.0 hub."),
            ("Power Bank 20000mAh", 34.99, "USB-C PD power bank, 20000mAh."),
            ("SSD 1TB", 84.30, "NVMe M.2 SSD, 1TB, up to 3500MB/s."),
            ("Smart Plug", 12.00, "Wi-Fi smart plug with energy monitoring."),
        ],
    )

    # --- XSS lab: stored guestbook comments ---
    cur.execute("""
        CREATE TABLE comments (
            id     INTEGER PRIMARY KEY,
            author TEXT NOT NULL,
            body   TEXT NOT NULL
        )""")
    cur.executemany(
        "INSERT INTO comments (author, body) VALUES (?, ?)",
        [
            ("alice", "Great prices on the mechanical keyboard!"),
            ("bob", "Shipping took <b>forever</b> though."),
        ],
    )

    # --- IDOR lab: orders owned by users (user_id -> users.id) ---
    cur.execute("""
        CREATE TABLE orders (
            id       INTEGER PRIMARY KEY,
            user_id  INTEGER NOT NULL,
            item     TEXT NOT NULL,
            total    REAL NOT NULL,
            address  TEXT NOT NULL,
            note     TEXT NOT NULL
        )""")
    cur.executemany(
        "INSERT INTO orders (user_id, item, total, address, note) VALUES (?, ?, ?, ?, ?)",
        [
            (2, "Wireless Mouse x2", 49.00, "12 Elm St, Springfield", "Leave at door"),
            (3, "27\" Monitor", 199.00, "9 Oak Ave, Shelbyville", "Call on arrival"),
            (2, "USB-C Cable x4", 39.96, "12 Elm St, Springfield", "-"),
            (1, "Noise-Cancelling Headphones", 149.00, "1 Admin Rd, HQ", "FLAG{1d0r_n0_0wn3rsh1p_ch3ck_4b81}"),
            (3, "Smart Plug", 12.00, "9 Oak Ave, Shelbyville", "Gift wrap please"),
        ],
    )

    conn.commit()
    conn.close()
    print(f"[seed] Created fresh database at {DB_PATH}")


if __name__ == "__main__":
    seed()
