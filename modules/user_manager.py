import sqlite3
import bcrypt
import os

DB_FILE = "logs/users.db"

def init_db():
    os.makedirs("logs", exist_ok=True)
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    # Role: 'admin' or 'user', Wallet: የገንዘብ መጠን
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (username TEXT PRIMARY KEY, password_hash TEXT, tier TEXT, scans_used INTEGER, role TEXT DEFAULT 'user', wallet_balance REAL DEFAULT 0.0)''')
    conn.commit()
    
    # --- Admin መፍጠር ---
    # እርስዎ ሁልጊዜ Admin እንዲሆኑ
    admin_user = "erscomas"
    hashed = bcrypt.hashpw(b"891118", bcrypt.gensalt()).decode('utf-8')
    try:
        c.execute("INSERT INTO users (username, password_hash, tier, scans_used, role) VALUES (?, ?, ?, ?, ?)", 
                  (admin_user, hashed, "Pro", 0, "admin"))
        conn.commit()
    except sqlite3.IntegrityError:
        pass # አስቀድሞ ካለ ዝለል
    
    conn.close()

def register_user(username, password):
    init_db()
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    
    # Hash the password
    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    try:
        # Default tier is 'Free' with 0 scans used
        c.execute("INSERT INTO users (username, password_hash, tier, scans_used) VALUES (?, ?, ?, ?)", 
                  (username, hashed, "Free", 0))
        conn.commit()
        return True, "User registered successfully."
    except sqlite3.IntegrityError:
        return False, "Username already exists."
    finally:
        conn.close()

def authenticate_user(username, password):
    init_db()
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT password_hash FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    
    if row:
        hashed = row[0].encode('utf-8')
        if bcrypt.checkpw(password.encode('utf-8'), hashed):
            return True
    return False

def get_user_info(username):
    init_db()
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT tier, scans_used, role, wallet_balance FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    if row:
        return {"tier": row[0], "scans_used": row[1], "role": row[2], "wallet": row[3]}
    return None

def increment_scan_count(username):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("UPDATE users SET scans_used = scans_used + 1 WHERE username=?", (username,))
    conn.commit()
    conn.close()
def upgrade_user_to_pro(username):
    """Simulates upgrading a user to Pro tier (Stripe would call this via webhook)."""
    init_db()
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("UPDATE users SET tier='Pro', scans_used=0 WHERE username=?", (username,))
    conn.commit()
    conn.close()
    return True
