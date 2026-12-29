"""
src/ml/url_features.py
Helper functions that inspect a URL as plain text (never opens the site):
  1. extract_url_features(url) -> counts 20 simple clues inside the URL string
  2. extract_phiusiil_row(...) -> builds the 50 PhiUSIIL columns for LightGBM
"""

import re
from urllib.parse import urlparse

# Words commonly seen inside fake or phishing links
SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "paypal", "password", "confirm", "free", "bonus", "urgent", "suspended",
]

# Pattern that matches a raw IPv4 address like 192.168.1.10
IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
OBFUSCATED_RE = re.compile(r"%[0-9a-fA-F]{2}")


def extract_url_features(url):
    """Count 20 simple clues directly from a URL string."""
    text = str(url).strip()
    text_lower = text.lower()

    # Add http:// temporarily if missing so urlparse can read the domain
    if "://" in text:
        parse_target = text
    else:
        parse_target = "http://" + text

    try:
        parsed = urlparse(parse_target)
        domain = (parsed.hostname or "").lower()
    except ValueError:
        # Handle malformed URLs safely without crashing
        domain = ""

    # Split domain by dots (for example: "mail.google.com" -> ["mail", "google", "com"])
    if domain:
        parts = domain.split(".")
    else:
        parts = []

    # Last part is the TLD (for example: "com", "in", "tk")
    if len(parts) >= 2:
        tld = parts[-1]
    else:
        tld = ""

    # Anything before the main domain and TLD counts as a subdomain
    num_subdomains = len(parts) - 2
    if num_subdomains < 0:
        num_subdomains = 0

    # Check if the site uses a raw IP address instead of a website name
    if IP_PATTERN.match(domain):
        is_ip = 1
    else:
        is_ip = 0

    # Count digits, letters, and special characters using simple loops
    num_digits = 0
    num_letters = 0
    for ch in text:
        if ch.isdigit():
            num_digits = num_digits + 1
        elif ch.isalpha():
            num_letters = num_letters + 1
    num_special = len(text) - num_digits - num_letters

    # Count how many suspicious phishing words appear in the URL
    suspicious_count = 0
    for word in SUSPICIOUS_WORDS:
        if word in text_lower:
            suspicious_count = suspicious_count + 1

    # Avoid dividing by zero if the URL string is empty
    total_len = len(text)
    if total_len == 0:
        total_len = 1

    # Check HTTPS encryption and "www." prefix
    if text_lower.startswith("https://"):
        is_https = 1
    else:
        is_https = 0

    if domain.startswith("www."):
        has_www = 1
    else:
        has_www = 0

    return {
        "url_length": len(text),
        "domain_length": len(domain),
        "tld_length": len(tld),
        "is_https": is_https,
        "has_www": has_www,
        "is_domain_ip": is_ip,
        "num_subdomains": num_subdomains,
        "num_digits": num_digits,
        "digit_ratio": round(num_digits / total_len, 4),
        "num_letters": num_letters,
        "letter_ratio": round(num_letters / total_len, 4),
        "num_special_chars": num_special,
        "special_char_ratio": round(num_special / total_len, 4),
        "num_dots": text.count("."),
        "num_hyphens": text.count("-"),
        "num_slashes": text.count("/"),
        "num_equals": text.count("="),
        "num_qmarks": text.count("?"),
        "num_at": text.count("@"),
        "num_suspicious_words": suspicious_count,
    }


def _char_continuation_rate(domain):
    """Measure the longest smooth run of letters, digits, or symbols in the domain."""
    if not domain:
        return 0.0

    longest_alpha = 0
    for part in re.findall(r"[a-zA-Z]+", domain):
        if len(part) > longest_alpha:
            longest_alpha = len(part)

    longest_digit = 0
    for part in re.findall(r"\d+", domain):
        if len(part) > longest_digit:
            longest_digit = len(part)

    longest_other = 0
    for part in re.findall(r"[^a-zA-Z0-9]+", domain):
        if len(part) > longest_other:
            longest_other = len(part)

    total = longest_alpha + longest_digit + longest_other
    return round(total / max(len(domain), 1), 6)


def _match_score(source_text, title_text):
    """Rough percentage of words from source_text appearing in title_text."""
    if not source_text or not title_text:
        return 0.0

    tokens = []
    for word in re.split(r"[^a-z0-9]+", source_text.lower()):
        if len(word) >= 3:
            tokens.append(word)
    if not tokens:
        return 0.0

    title_low = title_text.lower()
    hits = 0
    for word in tokens:
        if word in title_low:
            hits = hits + 1
    return round((hits / len(tokens)) * 100.0, 2)


def _has_any_word(text, words):
    """Return 1 if any word in the list appears inside text, else 0."""
    for word in words:
        if word in text:
            return 1
    return 0


def extract_phiusiil_row(url, stats, html_text=None):
    """Build the exact 50 input columns required by url_model_phiusiil.pkl."""
    # Start with neutral PhiUSIIL dataset medians for any missing webpage HTML fields
    row = dict(stats["numeric_medians"])

    text = str(url).strip()
    text_lower = text.lower()
    feats = extract_url_features(text)

    if "://" in text:
        target = text
    else:
        target = "http://" + text

    try:
        host = (urlparse(target).hostname or "").lower()
    except ValueError:
        host = ""

    parts = host.split(".") if host else []
    tld = parts[-1] if len(parts) >= 2 else ""

    # Count URL obfuscation tokens like "%20"
    obf_count = len(OBFUSCATED_RE.findall(text))
    total_len = max(len(text), 1)
    other_special = max(
        feats["num_special_chars"] - feats["num_equals"] - feats["num_qmarks"] - text.count("&"),
        0,
    )

    # Fill the 21 URL-string features directly from the pasted URL
    row["URLLength"] = feats["url_length"]
    row["DomainLength"] = feats["domain_length"]
    row["IsDomainIP"] = feats["is_domain_ip"]
    row["TLD"] = tld
    row["CharContinuationRate"] = _char_continuation_rate(host)
    row["TLDLegitimateProb"] = stats["tld_legit_prob"].get(tld, stats["default_tld_legit_prob"])
    row["URLCharProb"] = stats["default_url_char_prob"]
    row["TLDLength"] = len(tld)
    row["NoOfSubDomain"] = feats["num_subdomains"]
    row["HasObfuscation"] = 1 if obf_count > 0 else 0
    row["NoOfObfuscatedChar"] = obf_count
    row["ObfuscationRatio"] = round(obf_count / total_len, 4)
    row["NoOfLettersInURL"] = feats["num_letters"]
    row["LetterRatioInURL"] = feats["letter_ratio"]
    row["NoOfDegitsInURL"] = feats["num_digits"]
    row["DegitRatioInURL"] = feats["digit_ratio"]
    row["NoOfEqualsInURL"] = feats["num_equals"]
    row["NoOfQMarkInURL"] = feats["num_qmarks"]
    row["NoOfAmpersandInURL"] = text.count("&")
    row["NoOfOtherSpecialCharsInURL"] = other_special
    row["SpacialCharRatioInURL"] = round(other_special / total_len, 4)
    row["IsHTTPS"] = feats["is_https"]

    # Fill keyword flags from URL (and HTML if fetched safely)
    combined_low = text_lower + (" " + html_text.lower() if html_text else "")
    row["Bank"] = 1 if "bank" in combined_low else 0
    row["Pay"] = _has_any_word(combined_low, ["pay", "payment", "billing"])
    row["Crypto"] = _has_any_word(combined_low, ["crypto", "bitcoin", "wallet"])

    # If safe read-only HTML was fetched (live_check=True), fill webpage features too
    if html_text:
        html_low = html_text.lower()
        lines = html_text.splitlines()
        row["LineOfCode"] = len(lines)
        max_line = 0
        for line in lines:
            if len(line) > max_line:
                max_line = len(line)
        row["LargestLineLength"] = max_line

        match = TITLE_RE.search(html_text)
        title = re.sub(r"\s+", " ", match.group(1)).strip() if match else ""
        row["HasTitle"] = 1 if title else 0
        row["DomainTitleMatchScore"] = _match_score(host, title)
        row["URLTitleMatchScore"] = _match_score(text, title)
        row["HasFavicon"] = _has_any_word(html_low, ['rel="icon"', "shortcut icon"])
        row["IsResponsive"] = 1 if "viewport" in html_low else 0
        row["HasDescription"] = _has_any_word(html_low, ['name="description"', "name='description'"])
        row["NoOfiFrame"] = html_low.count("<iframe")
        row["HasExternalFormSubmit"] = 1 if re.search(r"<form[^>]+action=['\"]?https?://", html_low) else 0
        row["HasSocialNet"] = _has_any_word(
            html_low, ["twitter.com", "facebook.com", "linkedin.com", "instagram.com", "youtube.com"]
        )
        row["HasSubmitButton"] = _has_any_word(html_low, ['type="submit"', "type='submit'", "<button"])
        row["HasHiddenFields"] = _has_any_word(html_low, ['type="hidden"', "type='hidden'"])
        row["HasPasswordField"] = _has_any_word(html_low, ['type="password"', "type='password'"])
        row["HasCopyrightInfo"] = 1 if ("copyright" in html_low or "&copy;" in html_low or "\u00a9" in html_text) else 0
        row["NoOfImage"] = html_low.count("<img")
        row["NoOfCSS"] = html_low.count("stylesheet")
        row["NoOfJS"] = html_low.count("<script")
        row["NoOfEmptyRef"] = len(re.findall(r"href=['\"]?#['\"]?", html_low))
        row["NoOfExternalRef"] = len(re.findall(r"href=['\"]?https?://", html_low))
        row["NoOfSelfRef"] = max(html_low.count("href=") - row["NoOfEmptyRef"] - row["NoOfExternalRef"], 0)

    # Return in the exact column order expected by the trained LightGBM pipeline
    ordered = {}
    for col in stats["feature_order"]:
        ordered[col] = row[col]
    return ordered
