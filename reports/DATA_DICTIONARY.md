# CyberShield-AI Data Dictionary & Data Understanding

This document covers the two active datasets and the offline reputation archive used by the final CyberShield-AI application.

---

## 1. Business Requirements Mapping

| Requirement | Data / System Support |
|---|---|
| Flag suspicious links quickly without visiting unsafe sites | PhiUSIIL-derived URL lexical features (`inputs.py`) + offline Tranco Top 1M lookup (`url_intel.py`). |
| Flag phishing/spam emails and hidden links | Seven Phishing Email Datasets (word/bigram TF-IDF + `urls` flag) + regex link extraction (up to 5 links scanned via URL pipeline). |
| Prevent inflated/misleading test accuracy | Domain-grouped splits for URLs (`0` overlapping domain groups) and exact-text deduplication for emails. |
| Explain verdicts honestly | Readable URL clues (`url_features.py`), top model weights (`app.py`), and deterministic Layer 3 Guardian rules (`guardian_llm.py`). |
| Protect user privacy | Browser history stays in `localStorage` (max 50 summaries); live network checks and optional LLM advice default to `false`. |

---

## 2. Data Sources

| Source | Origin / License | Raw Size | Final Modeled Rows |
|---|---|---:|---:|
| **PhiUSIIL Phishing URL Dataset** | UCI ML Repository ID `967` (CC BY 4.0) | 235,370 cleaned CSV rows (57 cols after ETL) | **219,020** unique normalized hosts (`141,707` train / `24,255` cal / `53,058` test) |
| **Seven Phishing Email Datasets** | Hugging Face `puyang2025/seven-phishing-email-datasets` (`TREC-05/06/07`, `CEAS-08`, `Enron`, `Assassin`, `Ling`) | 200,437 cleaned CSV rows | **200,397** unique email texts (`160,326` train / `40,071` test) |
| **Tranco Top 1 Million** | `https://tranco-list.eu/` (`output/ml_data/tranco_top1m.zip`) | ~1,000,000 ranked domains | Offline lookup dictionary (`host -> rank`) |

---

## 3. URL Model Features & Target (`url_best.pkl`)

Built identically by `src/ml/inputs.py:model_features()` for training (`03_URL_Model_Training.ipynb`) and Flask inference.

- **Target:** `is_malicious` (`0` = legitimate/safe, `1` = phishing).
- **Input features (`40,050` encoded columns total):**

| Feature | Type | Description |
|---|---|---|
| `host` | Text (char TF-IDF) | Lowercase hostname with leading `www.` removed. |
| `ending` | Categorical (One-Hot) | Top-level domain / last hostname label (e.g., `com`, `org`). |
| `host_length` | Numeric | Total character length of `host`. |
| `longest_label` | Numeric | Length of the longest dot-separated label in `host`. |
| `dots` | Numeric | Number of `.` characters in `host`. |
| `hyphens` | Numeric | Number of `-` characters in `host`. |
| `digits` | Numeric | Count of numeric digits (`0-9`) in `host`. |
| `digit_share` | Numeric (0–1) | `digits / len(host)`. |
| `different_characters` | Numeric | Number of unique characters in `host`. |
| `punycode` | Binary (`0`/`1`) | `1` if `xn--` appears in `host` (IDN homograph check). |
| `sensitive_terms` | Numeric (`0–3`) | Capped count of suspicious keywords in host/path/query (`login`, `verify`, `bank`, etc.). |
| `credential_terms` | Binary (`0`/`1`) | `1` if `signin`, `login`, `password`, or `verify` appears in decoded URL text. |

- **Additional UI-only clues** (`src/ml/url_features.py:url_clues()`): `is_https`, `has_www`, `is_domain_ip`, `num_subdomains`, `digit_ratio`, `letter_ratio`, `special_char_ratio`, `external_redirect`, `executable` (never fed into the saved classifier; shown for human review and Guardian rules).
- **Excluded leakage/unavailable columns:** `FILENAME`, `URL`, `Domain`, `Title`, `URLSimilarityIndex`, and webpage-only HTML stats that cannot be recovered offline.

---

## 4. Email Model Features & Target (`email_best.pkl`)

Built by `04_Email_Model_Training.ipynb` and called by `app.py`.

- **Target:** `label` (`0` = legitimate/ham, `1` = phishing/spam).
- **Input features (`20,002` encoded columns total):**

| Feature | Type | Description |
|---|---|---|
| `text_combined` | Text (word + bigram TF-IDF) | Combined `subject` + `body` text capped to `20,000` features. |
| `urls` | Binary (One-Hot, 2 cols) | `1` if at least one `http://`, `https://`, or `www.` link matches `LINK_PATTERN`, else `0`. |

- **Excluded columns:** `dataset_name`, `original_split`, `sender` (corpus/source leakage excluded during modeling).

---

## 5. Data Quality & Key Findings

1. **Original URL schema bias:** In raw PhiUSIIL, all `134,850` legitimate URLs began with `https://www.` and had no path slash after the host, while only `2.43%` of phishing URLs shared that prefix. Replacing HTML/prefix-dependent features with normalized hostname features removed that shortcut.
2. **Domain overlap leakage:** The original row-based URL split shared `2,894` domain groups across train and test. Switching to `GroupShuffleSplit` achieved **`0` overlapping groups**.
3. **Conflicting & duplicate rows:** Normalized duplicate URLs with conflicting labels were removed (`235,370 -> 219,020`), and repeated email texts across train/test were removed (`200,437 -> 200,397`, removing 16 overlapping test emails).
4. **No synthetic oversampling:** Original class balances were preserved (no SMOTE/ADASYN).
5. **Known limitations:** Detailed false-alarm experiments and security/SSRF constraints are documented in [SCAN_AUDIT.md](SCAN_AUDIT.md).
