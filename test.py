"""
test.py
Simple test script for CyberShield-AI (run with: python test.py).
Checks:
  1. Saved URL model on sample safe and phishing links (offline, fast)
  2. Saved Email model on sample safe and phishing emails
  3. Flask web routes (/, /api/metrics, /api/scan-url, /api/scan-email)
"""

import sys

import app as web_app

# Track how many checks pass or fail
passed = 0
failed = 0


def check(test_name, condition, detail=""):
    """Print PASS or FAIL for one test."""
    global passed, failed
    if condition:
        passed = passed + 1
        print(f"[PASS] {test_name} {detail}")
    else:
        failed = failed + 1
        print(f"[FAIL] {test_name} {detail}")


def main():
    # Create a fake Flask browser client (no need to start a server)
    client = web_app.app.test_client()

    print("--- 1. Testing Flask Pages & Metrics ---")
    home_res = client.get("/")
    check("Home page loads", home_res.status_code == 200, f"(HTTP {home_res.status_code})")

    scan_page_res = client.get("/scanner")
    check("Scanner page loads", scan_page_res.status_code == 200, f"(HTTP {scan_page_res.status_code})")

    dash_res = client.get("/dashboard")
    check("Dashboard page loads", dash_res.status_code == 200, f"(HTTP {dash_res.status_code})")

    models_res = client.get("/models")
    check("Legacy /models redirects to /dashboard", models_res.status_code == 302, f"(HTTP {models_res.status_code})")

    favicon_res = client.get("/favicon.ico")
    check("Favicon loads", favicon_res.status_code == 200, f"(HTTP {favicon_res.status_code})")

    metrics_res = client.get("/api/metrics")
    metrics = metrics_res.get_json() or {}
    has_url = "url" in metrics and len(metrics["url"]["models"]) >= 4
    has_email = "email" in metrics and len(metrics["email"]["models"]) >= 4
    check("Metrics JSON has URL + Email model benchmarks", metrics_res.status_code == 200 and has_url and has_email)

    print("\n--- 2. Testing URL Scanner (3-Layer Offline) ---")
    url_tests = [
        ("https://github.com/Mithun-J/cyber_ai", "safe"),
        ("https://google.com", "safe"),
        ("http://sbi-kyc-update-account.tk/verify", "danger"),
        ("http://192.168.1.10/bank/verify-login.php", "danger"),
    ]

    for url, expected_tier in url_tests:
        res = client.post("/api/scan-url", json={"url": url, "live_check": False, "use_llm": False})
        data = res.get_json() or {}
        actual_tier = data.get("risk_tier")
        verdict = data.get("prediction")
        prob = data.get("phishing_probability")
        check(
            f"URL: {url}",
            res.status_code == 200 and actual_tier == expected_tier,
            f"-> {verdict} (ML risk: {prob}%)",
        )

    print("\n--- 3. Testing Email Scanner ---")
    safe_email = {
        "subject": "Project meeting notes for Friday",
        "body": "Hi team, please check the updated schedule for our review meeting tomorrow at 10 AM.",
    }
    res_safe = client.post("/api/scan-email", json=safe_email)
    data_safe = res_safe.get_json() or {}
    check(
        "Safe email",
        res_safe.status_code == 200 and data_safe.get("risk_tier") == "safe",
        f"-> {data_safe.get('prediction')} (ML risk: {data_safe.get('phishing_probability')}%)",
    )

    phish_email = {
        "subject": "URGENT: Your bank account is suspended",
        "body": "Dear customer, verify your password now at http://sbi-kyc-update-account.tk/verify",
    }
    res_phish = client.post("/api/scan-email", json=phish_email)
    data_phish = res_phish.get_json() or {}
    found_links = len(data_phish.get("extracted_urls", []))
    check(
        "Phishing email + embedded link",
        res_phish.status_code == 200 and data_phish.get("risk_tier") == "danger" and found_links == 1,
        f"-> {data_phish.get('prediction')} (ML risk: {data_phish.get('phishing_probability')}%, links={found_links})",
    )

    print("\n--- 4. Testing Input Validation ---")
    bad_url = client.post("/api/scan-url", json={"url": ""})
    check("Empty URL returns 400 error", bad_url.status_code == 400)

    print(f"\nSummary: {passed} passed, {failed} failed")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
