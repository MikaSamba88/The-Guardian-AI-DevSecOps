"""
Telia Internal Customer Portal — Demo Application.

DELIBERATELY VULNERABLE for DevSecOps hackathon demonstration.
Each vulnerability is clearly marked for SAST scanner validation.
"""
import json
import sqlite3
import os
import pickle
import yaml
from flask import Flask, request, render_template_string, redirect, render_template, jsonify

app = Flask(__name__)

# VULNERABILITY 1: Hardcoded secrets (CWE-798)
SECRET_KEY = "telia-internal-secret-key-2026-prod"
DATABASE_PASSWORD = "T3lia_Adm1n_2026!"
API_TOKEN = "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"
STRIPE_SECRET = "sk_live_51N3xR2KjT7vL8mQpW9sD0fG"
JWT_SECRET = "telia-jwt-signing-key-do-not-share"

# VULNERABILITY 2: Debug mode enabled in production (CWE-489)
app.debug = True


def get_db_connection():
    """Create a database connection."""
    conn = sqlite3.connect("portal.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the demo database with sample Telia data."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS customers (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT,
            subscription TEXT,
            status TEXT DEFAULT 'active'
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        )
    """)

    sample_customers = [
        (1, "Erik Lindqvist", "erik.lindqvist@example.se", "+46701234567", "Telia Komplett 40GB", "active"),
        (2, "Anna Bergström", "anna.bergstrom@example.se", "+46709876543", "Telia Lagom 10GB", "active"),
        (3, "Magnus Johansson", "magnus.j@example.se", "+46731112233", "Telia Stor 100GB", "suspended"),
        (4, "Sofia Karlsson", "sofia.k@example.se", "+46724445566", "Telia Business Pro", "active"),
        (5, "Oscar Nilsson", "oscar.n@example.se", "+46707778899", "Telia Family 4-pack", "active"),
    ]
    sample_users = [
        (1, "admin", "admin123", "admin"),
        (2, "support", "support2026", "user"),
    ]

    cursor.executemany(
        "INSERT OR IGNORE INTO customers (id, name, email, phone, subscription, status) VALUES (?, ?, ?, ?, ?, ?)",
        sample_customers,
    )
    cursor.executemany(
        "INSERT OR IGNORE INTO users (id, username, password, role) VALUES (?, ?, ?, ?)",
        sample_users,
    )
    conn.commit()
    conn.close()


@app.route("/")
def index():
    """Landing page for Telia Internal Portal."""
    return render_template("index.html")


@app.route("/customers/search")
def customer_search():
    """
    Customer search endpoint.

    VULNERABILITY 3: SQL Injection via string concatenation (CWE-89)
    User input is directly interpolated into the SQL query without
    parameterization, allowing arbitrary SQL execution.
    """
    query = request.args.get("q", "")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM customers WHERE name LIKE '%{query}%'")
    results = cursor.fetchall()
    conn.close()

    html = "<h2>Customer Search Results</h2>"
    html += f"<p>Search: {query}</p><table border='1'><tr><th>ID</th><th>Name</th><th>Email</th><th>Subscription</th><th>Status</th></tr>"
    for row in results:
        html += f"<tr><td>{row['id']}</td><td>{row['name']}</td><td>{row['email']}</td><td>{row['subscription']}</td><td>{row['status']}</td></tr>"
    html += "</table>"
    return html


@app.route("/customer/<int:customer_id>")
def customer_profile(customer_id):
    """
    Customer profile page.

    VULNERABILITY 4: Cross-Site Scripting via render_template_string (CWE-79)
    User-controlled parameter is rendered directly in a Jinja2 template
    string without escaping, enabling script injection.
    """
    name = request.args.get("name", "Unknown Customer")
    return render_template_string(
        f"""
        <h1>Telia Customer Profile</h1>
        <h2>Customer #{customer_id}: {name}</h2>
        <p>Subscription details loading...</p>
        """
    )


@app.route("/subscriptions")
def subscriptions():
    """
    Subscription overview endpoint.

    VULNERABILITY 5: Unsafe YAML deserialization (CWE-502)
    yaml.load() without a safe Loader allows arbitrary Python object
    instantiation, enabling remote code execution.
    """
    filter_config = request.args.get("filter", "status: active")
    parsed = yaml.load(filter_config, Loader=yaml.FullLoader)  # noqa: S506 — unsafe Loader
    return jsonify({"filter_applied": str(parsed), "subscriptions": [
        {"plan": "Telia Komplett 40GB", "price": "449 kr/mån", "status": "active"},
        {"plan": "Telia Lagom 10GB", "price": "299 kr/mån", "status": "active"},
        {"plan": "Telia Business Pro", "price": "699 kr/mån", "status": "active"},
    ]})


@app.route("/invoices/export")
def invoice_export():
    """
    Invoice export endpoint.

    VULNERABILITY 6: Command Injection via os.system (CWE-78)
    User-controlled format parameter is passed directly to os.system(),
    allowing arbitrary command execution on the server.
    """
    export_format = request.args.get("format", "csv")
    output_file = f"/tmp/invoices.{export_format}"
    os.system(f"echo 'Invoice data export' > {output_file}")
    return f"Invoices exported to {output_file}"


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Login endpoint.

    VULNERABILITY 7: SQL Injection in authentication (CWE-89)
    Credentials are interpolated directly into the SQL query,
    allowing authentication bypass via SQL injection.
    VULNERABILITY 8: No rate limiting on authentication (CWE-307)
    """
    if request.method == "GET":
        return render_template_string("""
            <h1>Telia Portal Login</h1>
            <form method="POST">
                <label>Username:</label><input name="username" type="text"><br>
                <label>Password:</label><input name="password" type="password"><br>
                <button type="submit">Log In</button>
            </form>
        """)

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    )
    user = cursor.fetchone()
    conn.close()

    if user:
        return f"<h1>Welcome, {username}!</h1><p>Role: {user['role']}</p>"
    return "<h1>Login failed</h1><p>Invalid credentials.</p>", 401


@app.route("/api/config")
def api_config():
    """
    API configuration endpoint.

    VULNERABILITY 9: Sensitive data exposure (CWE-200)
    Internal configuration including secrets is exposed via an
    unauthenticated API endpoint.
    """
    return jsonify({
        "api_version": "2.1.0",
        "database_host": "db-prod-telia.internal",
        "database_password": DATABASE_PASSWORD,
        "stripe_key": STRIPE_SECRET,
        "jwt_secret": JWT_SECRET,
        "debug_mode": True,
        "internal_api_token": API_TOKEN,
    })


@app.route("/redirect")
def open_redirect():
    """
    Redirect endpoint.

    VULNERABILITY 10: Open Redirect (CWE-601)
    User-controlled URL parameter is used directly in redirect()
    without validation, enabling phishing attacks.
    """
    url = request.args.get("url", "/")
    return redirect(url)


@app.route("/api/import", methods=["POST"])
def data_import():
    """
    Data import endpoint.

    VULNERABILITY 11: Insecure deserialization via pickle (CWE-502)
    Untrusted data is deserialized using pickle.loads(), allowing
    arbitrary code execution through crafted pickle payloads.
    """
    data = request.get_data()
    obj = pickle.loads(data)
    return jsonify({"imported": str(obj), "status": "success"})


@app.route("/customers/export")
def customer_export():
    """
    Customer data export endpoint.

    VULNERABILITY 13: Path traversal via user input (CWE-22)
    User-controlled filename parameter is concatenated into a file path
    without sanitization, allowing directory traversal.
    VULNERABILITY 14: Sensitive data written to predictable location (CWE-532)
    """
    export_format = request.args.get("format", "csv")
    filename = request.args.get("filename", "customers")
    export_path = f"/tmp/exports/{filename}.{export_format}"

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM customers")
    rows = cursor.fetchall()
    conn.close()

    # Write customer PII to an unprotected temp file
    with open(export_path, "w") as f:
        for row in rows:
            f.write(f"{row['id']},{row['name']},{row['email']},{row['phone']},{row['subscription']}\n")

    return f"Exported {len(rows)} customers to {export_path}"


@app.route("/api/customers/bulk", methods=["POST"])
def bulk_customer_update():
    """
    Bulk customer update API endpoint.

    VULNERABILITY 15: Mass assignment via unsanitized dict merge (CWE-915)
    User-controlled JSON is merged directly into database update without
    filtering allowed fields, enabling privilege escalation.
    VULNERABILITY 16: Logging sensitive data (CWE-532)
    Full request payload including PII is written to application log.
    """
    import logging
    data = request.get_json(force=True)
    logging.info(f"Bulk update request: {data}")

    conn = get_db_connection()
    cursor = conn.cursor()
    for customer in data.get("customers", []):
        fields = ", ".join(f"{k} = '{v}'" for k, v in customer.items() if k != "id")
        cursor.execute(f"UPDATE customers SET {fields} WHERE id = {customer.get('id', 0)}")
    conn.commit()
    conn.close()
    return jsonify({"status": "updated", "count": len(data.get("customers", []))})


@app.route("/api/customers/search", methods=["GET"])
def api_customer_search():
    """
    Customer search API with JSONP support.

    VULNERABILITY 17: JSONP callback injection (CWE-79)
    User-controlled callback parameter is reflected without sanitization,
    enabling cross-site scripting via JSONP.
    """
    query = request.args.get("q", "")
    callback = request.args.get("callback", "")

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM customers WHERE name LIKE '%{query}%'")
    results = [dict(row) for row in cursor.fetchall()]
    conn.close()

    json_data = json.dumps(results)
    if callback:
        return f"{callback}({json_data})", 200, {"Content-Type": "application/javascript"}
    return jsonify(results)


# Initialize database on startup
init_db()


if __name__ == "__main__":
    # VULNERABILITY 12: Binding to all interfaces (CWE-668)
    app.run(host="0.0.0.0", port=5000, debug=True)
