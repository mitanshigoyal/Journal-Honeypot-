"""
secure_journal_prototype.py
Single-file Flask prototype for: Secure Journal + Honeypot + Email Alerts + Dashboard

What this file does:
- Creates minimal Flask app with signup/login
- Tracks failed login attempts by IP and triggers honeypot after threshold
- Sends email alert (via SMTP) when honeypot triggers (reads env vars)
- Logs attempts to SQLite (creates DB automatically)
- Generates a simple Folium IP map and a Chart.js chart for the dashboard
- Encrypts real journal entries using Fernet
- Writes basic HTML templates to ./templates on startup so you can run with a single file

Run:
1. pip install flask cryptography folium requests
2. (optional) set environment variables: APP_EMAIL, APP_EMAIL_PASSWORD, IPINFO_TOKEN
3. python secure_journal_prototype.py
4. Open http://127.0.0.1:5000/

Notes:
- This is a prototype for educational/demo purposes. Do NOT use as-is in production.
- Configure proper email provider, TLS/SSL, secret storage, and deploy behind HTTPS for production.

"""

from flask import Flask, request, session, redirect, url_for, render_template, render_template_string, flash
import sqlite3
import os
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import smtplib
from email.mime.text import MIMEText
from cryptography.fernet import Fernet
import requests
import folium
import json

# ------------------ Configuration ------------------
APP_SECRET = os.getenv('APP_SECRET', 'dev_secret_change_me')
DB_PATH = os.path.join(os.path.dirname(__file__), 'database.db')
HONEYPOT_THRESHOLD = 5
TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), 'templates')

# Email config (optional)
APP_EMAIL = os.getenv('APP_EMAIL')
APP_EMAIL_PASSWORD = os.getenv('APP_EMAIL_PASSWORD')
IPINFO_TOKEN = os.getenv('IPINFO_TOKEN')  # optional for better geo lookup

# Create app
app = Flask(__name__)
app.secret_key = APP_SECRET

# Ensure templates directory exists
os.makedirs(TEMPLATES_DIR, exist_ok=True)

# ------------------ Helper: Templates ------------------
# We'll write simple templates to templates/ so render_template works normally
LOGIN_HTML = '''
<!doctype html>
<title>Secure Journal - Login</title>
<h2>Secure Journal</h2>
{% with messages = get_flashed_messages() %}
  {% if messages %}
    <ul>{% for m in messages %}<li>{{ m }}</li>{% endfor %}</ul>
  {% endif %}
{% endwith %}
<form method="post" action="{{ url_for('login') }}">
  Username: <input name="username"><br>
  Password: <input name="password" type="password"><br>
  <button type="submit">Login</button>
</form>
<p>Or <a href="{{ url_for('signup') }}">Sign up</a></p>
'''

SIGNUP_HTML = '''
<!doctype html>
<title>Sign Up</title>
<h2>Create account</h2>
<form method="post" action="{{ url_for('signup') }}">
  Username: <input name="username"><br>
  Password: <input name="password" type="password"><br>
  <button type="submit">Sign Up</button>
</form>
<p><a href="{{ url_for('login') }}">Back to login</a></p>
'''

JOURNAL_HTML = '''
<!doctype html>
<title>Your Journal</title>
<h2>Real Journal (Encrypted)</h2>
<p>User: {{ user }}</p>
<form method="post" action="{{ url_for('journal') }}">
  <textarea name="content" rows="6" cols="60"></textarea><br>
  <button type="submit">Add Entry</button>
</form>
<ul>
  {% for row in entries %}
    <li><b>{{ row.timestamp }}</b>: {{ row.content }}</li>
  {% endfor %}
</ul>
<p><a href="{{ url_for('logout') }}">Logout</a></p>
'''

HONEYPOT_HTML = '''
<!doctype html>
<title>Honeypot Journal</title>
<h2>Journal</h2>
<p>This looks real — but it's a decoy.</p>
<ul>
  {% for item in dummy %}
    <li>{{ item }}</li>
  {% endfor %}
</ul>
<p>Note: This session is being logged. <a href="{{ url_for('logout') }}">Logout</a></p>
'''

DASHBOARD_HTML = '''
<!doctype html>
<title>Admin Dashboard</title>
<h2>Admin Dashboard</h2>
<p>Total Attempts: {{ total_attempts }} | Honeypot Triggers: {{ honeypot_count }}</p>
<canvas id="attemptChart" width="600" height="200"></canvas>
<div>
  <h3>IP Map</h3>
  <iframe src="/ip_map" width="800" height="500"></iframe>
</div>
<p><a href="{{ url_for('logout') }}">Logout</a></p>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<script>
const labels = {{ labels | safe }};
const counts = {{ counts | safe }};
const ctx = document.getElementById('attemptChart');
const chart = new Chart(ctx, {
  type: 'bar',
  data: {
    labels: labels,
    datasets: [{ label: 'Failed attempts by day', data: counts }]
  }
});
</script>
'''

# Write templates once
open(os.path.join(TEMPLATES_DIR, 'login.html'), 'w').write(LOGIN_HTML)
open(os.path.join(TEMPLATES_DIR, 'signup.html'), 'w').write(SIGNUP_HTML)
open(os.path.join(TEMPLATES_DIR, 'journal.html'), 'w').write(JOURNAL_HTML)
open(os.path.join(TEMPLATES_DIR, 'honeypot.html'), 'w').write(HONEYPOT_HTML)
open(os.path.join(TEMPLATES_DIR, 'dashboard.html'), 'w').write(DASHBOARD_HTML)

# ------------------ DB Utilities ------------------

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )
    ''')
    cur.execute('''
    CREATE TABLE IF NOT EXISTS journal_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        content TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    cur.execute('''
    CREATE TABLE IF NOT EXISTS login_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        ip TEXT,
        success INTEGER,
        honeypot_triggered INTEGER,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        lat REAL,
        lon REAL
    )
    ''')
    conn.commit()
    conn.close()

init_db()

# ------------------ Encryption (Fernet) ------------------
KEY_FILE = os.path.join(os.path.dirname(__file__), 'secret.key')
if not os.path.exists(KEY_FILE):
    key = Fernet.generate_key()
    with open(KEY_FILE, 'wb') as f:
        f.write(key)
else:
    key = open(KEY_FILE, 'rb').read()
fernet = Fernet(key)

# ------------------ Simple in-memory failed attempts tracker ------------------
failed_attempts = {}  # key: ip, value: count

# ------------------ Utilities: Geo & Email ------------------

def ip_to_location(ip):
    # Try ipinfo (if token provided) else basic ipinfo.io
    try:
        url = f'https://ipinfo.io/{ip}/json'
        headers = {}
        if IPINFO_TOKEN:
            url = f'https://ipinfo.io/{ip}/json?token={IPINFO_TOKEN}'
        r = requests.get(url, timeout=3)
        data = r.json()
        loc = data.get('loc')  # like "lat,lon"
        if loc:
            lat, lon = map(float, loc.split(','))
            return lat, lon
    except Exception as e:
        pass
    return None, None


def send_alert_email(username, ip):
    # If email config not present, fall back to printing
    subject = 'ALERT: Honeypot Triggered'
    body = f"""
    🚨 Honeypot Triggered 🚨
    Username: {username}
    IP: {ip}
    Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    Action: Honeypot activated after multiple failed login attempts.
    """
    if not APP_EMAIL or not APP_EMAIL_PASSWORD:
        print('--- EMAIL ALERT (missing creds) ---')
        print(subject)
        print(body)
        return
    try:
        msg = MIMEText(body)
        msg['Subject'] = subject
        msg['From'] = APP_EMAIL
        msg['To'] = APP_EMAIL
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as server:
            server.login(APP_EMAIL, APP_EMAIL_PASSWORD)
            server.send_message(msg)
        print('Email alert sent')
    except Exception as e:
        print('Failed to send email:', e)

# ------------------ Routes ------------------

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('journal'))
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        hashed = generate_password_hash(password)
        conn = get_db()
        try:
            conn.execute('INSERT INTO users (username, password) VALUES (?,?)', (username, hashed))
            conn.commit()
            flash('Account created — please login')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username already exists')
        finally:
            conn.close()
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    ip = request.remote_addr or '0.0.0.0'
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db()
        cur = conn.execute('SELECT id, password FROM users WHERE username=?', (username,))
        row = cur.fetchone()
        success = 0
        honeypot_triggered = 0
        if row and check_password_hash(row['password'], password):
            # legitimate login
            session['user_id'] = row['id']
            session['username'] = username
            failed_attempts[ip] = 0
            success = 1
            conn.execute('INSERT INTO login_logs (username, ip, success, honeypot_triggered) VALUES (?,?,?,?)', (username, ip, success, honeypot_triggered))
            conn.commit()
            conn.close()
            return redirect(url_for('journal'))
        else:
            # failed attempt
            failed_attempts[ip] = failed_attempts.get(ip, 0) + 1
            if failed_attempts[ip] >= HONEYPOT_THRESHOLD:
                # Trigger honeypot: pretend login succeeded but open honeypot page
                honeypot_triggered = 1
                conn.execute('INSERT INTO login_logs (username, ip, success, honeypot_triggered) VALUES (?,?,?,?)', (username, ip, success, honeypot_triggered))
                conn.commit()
                # lookup geo, save to last row
                lat, lon = ip_to_location(ip)
                if lat and lon:
                    conn.execute('UPDATE login_logs SET lat=?, lon=? WHERE id=(SELECT MAX(id) FROM login_logs)', (lat, lon))
                    conn.commit()
                conn.close()
                send_alert_email(username, ip)
                # render honeypot
                dummy = [
                    "Met CTO today. Need to move the backup key to /opt/secure/backup.key",
                    "Project notes: admin_passwords.xlsx (encrypted?)",
                    "TODO: rotate keys monthly"
                ]
                return render_template('honeypot.html', dummy=dummy)
            else:
                conn.execute('INSERT INTO login_logs (username, ip, success, honeypot_triggered) VALUES (?,?,?,?)', (username, ip, success, honeypot_triggered))
                conn.commit()
                conn.close()
                flash('Invalid credentials')
                return redirect(url_for('login'))
    return render_template('login.html')

@app.route('/journal', methods=['GET', 'POST'])
def journal():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    user_id = session['user_id']
    username = session.get('username')
    conn = get_db()
    if request.method == 'POST':
        content = request.form['content']
        encrypted = fernet.encrypt(content.encode()).decode()
        conn.execute('INSERT INTO journal_entries (user_id, content) VALUES (?,?)', (user_id, encrypted))
        conn.commit()
    cur = conn.execute('SELECT content, timestamp FROM journal_entries WHERE user_id=? ORDER BY timestamp DESC', (user_id,))
    rows = cur.fetchall()
    entries = []
    for r in rows:
        try:
            decrypted = fernet.decrypt(r['content'].encode()).decode()
        except Exception:
            decrypted = '(cannot decrypt)'
        entries.append({'content': decrypted, 'timestamp': r['timestamp']})
    conn.close()
    return render_template('journal.html', user=username, entries=entries)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    # Simple admin gate: check specific username (for prototype)
    if session.get('username') != 'admin':
        return "Forbidden: login as 'admin' to view dashboard", 403
    conn = get_db()
    cur = conn.execute('SELECT COUNT(*) as c FROM login_logs')
    total_attempts = cur.fetchone()['c']
    cur = conn.execute('SELECT COUNT(*) as c FROM login_logs WHERE honeypot_triggered=1')
    honeypot_count = cur.fetchone()['c']

    # build chart data: failed attempts per day (last 14 days)
    cur = conn.execute("SELECT date(timestamp) as d, COUNT(*) as c FROM login_logs GROUP BY d ORDER BY d DESC LIMIT 14")
    data = cur.fetchall()[::-1]
    labels = [row['d'] for row in data]
    counts = [row['c'] for row in data]
    conn.close()
    return render_template('dashboard.html', total_attempts=total_attempts, honeypot_count=honeypot_count, labels=json.dumps(labels), counts=json.dumps(counts))

@app.route('/ip_map')
def ip_map():
    # Generate a folium map (saved to a temp HTML string)
    conn = get_db()
    cur = conn.execute('SELECT lat, lon, ip FROM login_logs WHERE lat IS NOT NULL AND lon IS NOT NULL')
    rows = cur.fetchall()
    conn.close()
    m = folium.Map(location=[20.5937, 78.9629], zoom_start=4)
    for r in rows:
        try:
            folium.CircleMarker(location=[r['lat'], r['lon']], radius=6, popup=f"IP: {r['ip']}").add_to(m)
        except Exception:
            pass
    return m._repr_html_()

# ------------------ Run ------------------
if __name__ == '__main__':
    print('Starting Secure Journal prototype...')
    print('Templates written to ./templates — open http://127.0.0.1:5000')
    app.run(debug=True)
