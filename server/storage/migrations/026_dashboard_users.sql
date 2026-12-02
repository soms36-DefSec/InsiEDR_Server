-- Dashboard accounts (username + password + role). Passwords are stored as scrypt hashes only.
CREATE TABLE IF NOT EXISTS dashboard_users (
    username      TEXT PRIMARY KEY,
    email         TEXT NOT NULL,
    role          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    last_sign_in  TEXT
);
