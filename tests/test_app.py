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
