from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3, os, secrets
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

app = Flask(__name__)
app.secret_key = open('secret.key').read() if os.path.exists('secret.key') else secrets.token_hex(16)

DATABASE = 'database.db'

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

# Track failed login attempts
# Track failed login attempts
login_attempts = 0


@app.route('/')
def home():
    if 'username' in session:
        return redirect(url_for('journal'))
    return redirect(url_for('login'))

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username']
        password = generate_password_hash(request.form['password'])
        conn = get_db()
        try:
            conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
            conn.commit()
            flash('Signup successful! You can now log in.')
        except sqlite3.IntegrityError:
            flash('Username already exists.')
        conn.close()
        return redirect(url_for('login'))
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    global login_attempts

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        conn.close()

        # ✅ GLOBAL CHECK — if total fails ≥ 5 → honeypot
        if login_attempts >= 5:
            session['honeypot'] = True
            session['username'] = username
            flash("Welcome back!")
            return redirect(url_for('honeypot_journal'))

        # ✅ Normal login
        if user and check_password_hash(user['password'], password):
            login_attempts = 0
            session['username'] = username
            flash('Login successful!')
            return redirect(url_for('journal'))

        else:
            login_attempts += 1
            flash('Invalid username or password.')

    return render_template('login.html')


@app.route('/journal', methods=['GET', 'POST'])
def journal():
    if 'username' not in session:
        return redirect(url_for('login'))

    conn = get_db()
    if request.method == 'POST':
        entry = request.form['entry']
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("INSERT INTO journal (username, entry, timestamp) VALUES (?, ?, ?)",
                     (session['username'], entry, timestamp))
        conn.commit()
    entries = conn.execute("SELECT entry, timestamp FROM journal WHERE username=?", (session['username'],)).fetchall()
    conn.close()
    return render_template('journal.html', entries=entries)

@app.route('/honeypot')
def honeypot_journal():
    if 'honeypot' not in session:
        return redirect(url_for('login'))
    dummy_entries = [
        "Shopping list: eggs, bread, passwords",
        "Meeting notes: Project X needs encryption",
        "Random ideas: use AI for journaling"
    ]
    return render_template('honeypot.html', dummy=dummy_entries)

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.')
    return redirect(url_for('login'))

if __name__ == '__main__':
    # Setup database if not exists
    conn = sqlite3.connect(DATABASE)
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        password TEXT NOT NULL
                    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS journal (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL,
                        entry TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    )""")
    conn.close()
    app.run(debug=True)
