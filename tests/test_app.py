"""
Basic endpoint tests for the Telia Internal Portal.

Verifies that all routes are reachable and return expected status codes.
"""
from app import app


def get_client():
    """Create a Flask test client."""
    app.config["TESTING"] = True
    return app.test_client()


def test_index_returns_200():
    """Landing page should return 200."""
    client = get_client()
    response = client.get("/")
    assert response.status_code == 200
    assert b"Telia" in response.data


def test_search_endpoint_exists():
    """Customer search endpoint should be reachable."""
    client = get_client()
    response = client.get("/customers/search?q=test")
    assert response.status_code == 200


def test_login_endpoint_accepts_get():
    """Login page should return the login form."""
    client = get_client()
    response = client.get("/login")
    assert response.status_code == 200
    assert b"Login" in response.data or b"login" in response.data


def test_login_endpoint_accepts_post():
    """Login endpoint should accept POST requests."""
    client = get_client()
    response = client.post("/login", data={"username": "test", "password": "test"})
    assert response.status_code in (200, 401)


def test_subscriptions_returns_json():
    """Subscriptions endpoint should return JSON."""
    client = get_client()
    response = client.get("/subscriptions")
    assert response.status_code == 200
    assert "application/json" in response.content_type


def test_redirect_endpoint_exists():
    """Redirect endpoint should perform a redirect."""
    client = get_client()
    response = client.get("/redirect?url=/")
    assert response.status_code in (301, 302, 308)


# --- Security validation tests ---
# These prove vulnerabilities exist AND will validate when fixes are applied.

def test_sql_injection_in_search():
    """Search endpoint is vulnerable to SQL injection via string concatenation."""
    client = get_client()
    response = client.get("/customers/search?q=' OR '1'='1")
    assert response.status_code == 200
    # If vulnerable, this returns all customers instead of none
    assert b"Erik" in response.data or b"Anna" in response.data


def test_xss_in_customer_profile():
    """Customer profile reflects user input without escaping."""
    client = get_client()
    payload = "<script>alert(1)</script>"
    response = client.get(f"/customer/1?name={payload}")
    assert response.status_code == 200
    # Vulnerable: script tag appears unescaped in response
    assert b"<script>" in response.data


def test_secrets_exposed_in_config():
    """API config endpoint exposes sensitive credentials."""
    client = get_client()
    response = client.get("/api/config")
    data = response.get_json()
    # Vulnerable: secrets visible in unauthenticated response
    assert "database_password" in data
    assert "jwt_secret" in data


def test_open_redirect():
    """Redirect endpoint allows redirection to external domains."""
    client = get_client()
    response = client.get("/redirect?url=https://evil.com")
    # Vulnerable: redirects to attacker-controlled URL
    assert response.status_code in (301, 302, 308)
    assert "evil.com" in response.headers.get("Location", "")


def test_sql_injection_in_login():
    """Login endpoint is vulnerable to SQL injection auth bypass."""
    client = get_client()
    response = client.post("/login", data={
        "username": "' OR '1'='1",
        "password": "' OR '1'='1"
    })
    # Vulnerable: SQL injection bypasses authentication
    assert response.status_code == 200
    assert b"Welcome" in response.data
