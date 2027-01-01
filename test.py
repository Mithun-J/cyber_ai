"""Simple offline checks for CyberShield-AI (run with: python test.py)."""
import app as flask_app
from src.ml.inputs import model_features, normalize_url, root_domain
from src.ml.url_intel import inspect_url_intel


def run_tests():
    # Use Flask's built-in test client (no server port or internet needed)
    client = flask_app.app.test_client()

    # 1. Check all four frontend pages load with HTTP 200
    for route in ["/", "/scanner", "/dashboard", "/team"]:
        response = client.get(route)
        assert response.status_code == 200, f"GET {route} returned {response.status_code}"

    # 2. Check metrics endpoint returns both trained models
    metrics_resp = client.get("/api/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.get_json()
    assert metrics["url"]["best_model"] == "Logistic Regression"
    assert metrics["email"]["best_model"] == "Linear SVM (Calibrated)"

    # 3. Check URL helper functions
    assert root_domain("mail.google.com") == "google.com"
    assert normalize_url("example.com") == "https://example.com"
    feats = model_features("https://secure-login.example.test/verify")
    assert feats["credential_terms"] == 1
    assert feats["sensitive_terms"] >= 2

    # 4. Check safe and suspicious URL scans (offline mode)
    safe_url = client.post("/api/scan-url", json={"url": "https://example.com"})
    assert safe_url.status_code == 200
    assert safe_url.get_json()["risk_tier"] == "safe"

    phish_url = client.post("/api/scan-url", json={"url": "http://secure-verify-account.example.test/login"})
    assert phish_url.status_code == 200
    assert phish_url.get_json()["risk_tier"] == "danger"

    # 5. Check safe and suspicious email scans (offline mode)
    safe_email = client.post(
        "/api/scan-email",
        json={"subject": "Team sync", "body": "Hi team, please share your notes before tomorrow morning."},
    )
    assert safe_email.status_code == 200
    assert safe_email.get_json()["risk_tier"] == "safe"

    phish_email = client.post(
        "/api/scan-email",
        json={
            "subject": "URGENT: Your bank account is suspended",
            "body": "Verify your password now at http://secure-verify-account.example.test/login",
        },
    )
    assert phish_email.status_code == 200
    assert phish_email.get_json()["risk_tier"] == "danger"
    assert len(phish_email.get_json()["extracted_urls"]) == 1

    # 6. Check invalid inputs return HTTP 400
    assert client.post("/api/scan-url", json={"url": "not a valid url"}).status_code == 400
    assert client.post("/api/scan-email", json={"subject": "", "body": "hi"}).status_code == 400

    # 7. Check SSRF guard blocks local/internal hosts for live checks
    blocked = inspect_url_intel("http://127.0.0.1/admin", live_check=True)
    assert blocked["live_status"] == "blocked_or_unsupported"
    blocked_local = inspect_url_intel("http://intranet.local/", live_check=True)
    assert blocked_local["live_status"] == "blocked_or_unsupported"

    print("PASS: All CyberShield-AI offline checks succeeded.")


if __name__ == "__main__":
    run_tests()
