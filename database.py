import sqlite3

def init_db():
    conn = sqlite3.connect("password_data.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            password_hash TEXT,
            length INTEGER,
            entropy REAL,
            breached INTEGER,
            breach_count INTEGER,
            strength_score INTEGER,
            strength_label TEXT,
            risk_level TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_to_db(data):
    conn = sqlite3.connect("password_data.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO password_logs (
            timestamp,
            password_hash,
            length,
            entropy,
            breached,
            breach_count,
            strength_score,
            strength_label,
            risk_level
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        data["timestamp"],
        data["hash"],
        data["length"],
        data["entropy"],
        int(data["breached"]),
        data["breach_count"],
        data["strength_score"],
        data["strength_label"],
        data["risk_level"]
    ))
    print("Database entry saved")
    conn.commit()
    conn.close()