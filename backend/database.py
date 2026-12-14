import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "phishguard.db")

def get_connection():
    return sqlite3.connect(DB_PATH)

def initialize_database():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            risk_score INTEGER,
            status TEXT,
            reasons TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()

def save_scan(email, score, status, reasons):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans (email, risk_score, status, reasons)
        VALUES (?, ?, ?, ?)
    """, (email, score, status, reasons))

    conn.commit()
    conn.close()

def get_history():
    conn = get_connection()
    conn.row_factory = sqlite3.Row

    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC")

    results = [dict(row) for row in cursor.fetchall()]

    conn.close()
    return results