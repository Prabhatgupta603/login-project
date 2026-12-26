import secrets
import sqlite3

from flask import Flask, abort, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
DB = "users.db"

CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { min-height: 100vh; display: flex; align-items: center; justify-content: center;
  padding: 16px; font-family: "Segoe UI", sans-serif;
  background: linear-gradient(135deg, #0f766e, #1e3a8a); }
.card { width: 100%; max-width: 380px; background: #fff; color: #111827;
  padding: 36px 28px; border-radius: 18px; box-shadow: 0 20px 50px rgba(0,0,0,.3); }
h1 { margin-bottom: 14px; }
label { display: block; font-weight: 600; margin-bottom: 6px; }
input[type=email], input[type=password] { width: 100%; padding: 12px; font-size: 16px;
  border: 1.5px solid #d1d5db; border-radius: 10px; margin-bottom: 16px; }
button { width: 100%; padding: 13px; font-size: 16px; color: #fff; background: #0f766e;
  border: 0; border-radius: 10px; cursor: pointer; margin-top: 8px; }
.msg { color: #b91c1c; margin-bottom: 12px; }
p.link { text-align: center; margin-top: 16px; }
"""

FORM = """
<!doctype html>
<title>{{ title }}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>{{ css|safe }}</style>
<main class="card">
  <h1>{{ title }}</h1>
  <p class="msg">{{ msg }}</p>
  <form method="post">
    <input type="hidden" name="token" value="{{ session.token }}">
    <label>Email</label>
    <input type="email" name="email" required>
    <label>Password</label>
    <input type="password" name="password" required minlength="6">
    {% if title == "Login" %}
      <label><input type="checkbox" name="remember"> Remember me</label>
    {% endif %}
    <button>{{ title }}</button>
  </form>
  <p class="link">
    {% if title == "Login" %}
      Account nahi hai? <a href="/signup">Sign up</a>
    {% else %}
      Account hai? <a href="/">Login</a>
    {% endif %}
  </p>
</main>
"""

HOME = """
<!doctype html>
<title>Home</title>
<style>{{ css|safe }}</style>
<main class="card">
  <h1>Welcome!</h1>
  <p>{{ email }}</p>
  <p class="link"><a href="/logout">Logout</a></p>
</main>
"""


def query(sql, args=()):
    con = sqlite3.connect(DB)
    with con:
        row = con.execute(sql, args).fetchone()
    con.close()
    return row


query("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT)")


@app.before_request
def check_token():
    session.setdefault("token", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("token") != session["token"]:
        abort(400)


@app.route("/signup", methods=["GET", "POST"])
def signup():
    msg = ""
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if not email or len(password) < 6:
            msg = "Email aur 6 characters ka password daaliye"
        else:
            try:
                query("INSERT INTO users (email, password) VALUES (?, ?)",
                      (email, generate_password_hash(password)))
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                msg = "Ye email pehle se registered hai"
    return render_template_string(FORM, css=CSS, title="Sign up", msg=msg)


@app.route("/", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        user = query("SELECT password FROM users WHERE email = ?", (email,))
        if user and check_password_hash(user[0], request.form["password"]):
            session["email"] = email
            session.permanent = "remember" in request.form
            return redirect(url_for("home"))
        msg = "Email ya password galat hai"
    return render_template_string(FORM, css=CSS, title="Login", msg=msg)


@app.route("/home")
def home():
    if "email" not in session:
        return redirect(url_for("login"))
    return render_template_string(HOME, css=CSS, email=session["email"])


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)