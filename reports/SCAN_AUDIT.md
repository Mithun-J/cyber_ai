# CyberShield-AI scan audit

30 December 2026. Local base c926d9e, branch fix/scan-evidence. No production changes or malicious site requests. The hosted dashboard and one offline example.com scan returned HTTP 200. The hosted response still showed 100% raw ML and Safe. The deployment's artifact hashes could not be checked remotely.

## Current local results

[URL training](../src/eda/03_URL_Model_Training.ipynb) and [email training](../src/eda/04_Email_Model_Training.ipynb) use three algorithms each. Each algorithm gets two settings. We select the highest mean phishing F1 across three training folds. These are the validation results at the best setting for each algorithm.

| Algorithm | URL F1 | Email F1 |
|---|---:|---:|
| Logistic regression | 79.83% | 98.00% |
| Linear SVM | 79.59% | 98.02% |
| Multinomial Naive Bayes | 72.59% | 94.83% |

The two leading email results differ by only 0.02 percentage points. Both winners use sigmoid calibration. The table below uses a 50% classification threshold after calibration. FP counts legitimate examples flagged by the classifier. FN counts phishing or spam examples it missed.

| Experiment | Accuracy | Precision | Recall | F1 | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Original URL, supplied engineered fields | 99.99% | 99.99% | 99.99% | 99.99% | 26968 | 2 | 2 | 20102 |
| First URL baseline, hostname only | 86.89% | 95.75% | 76.65% | 85.15% | 26166 | 884 | 6072 | 19936 |
| Current URL logistic regression | 89.89% | 95.44% | 83.37% | 88.99% | 26013 | 1037 | 4326 | 21682 |
| Previous email SVM, rescored on unique texts | 98.29% | 98.13% | 98.16% | 98.14% | 21244 | 346 | 340 | 18141 |
| Current email SVM | 98.34% | 98.07% | 98.32% | 98.20% | 21233 | 357 | 310 | 18171 |

The original 99.99% came from different features and a row split that shared domains. The useful URL comparison is between the last two URL runs on the same 53,058 hosts. The new model caught 1,746 additional phishing examples at the cost of 153 more false alarms. The new email model caught 30 more positive examples and produced 11 more false alarms.

- **URL.** Out of 235,370 source rows, normalization, removal of conflicting host labels and deduplication left 219,020 hosts. The split used 141,707 for fitting, 24,255 for calibration and 53,058 for testing. Domain groups never overlap across partitions. Fitting uses character TF-IDF, domain endings and ten numeric signals including sensitive terms in decoded paths and queries. The same feature function runs in Flask. Logistic regression won with C = 5. The held-out ROC-AUC was 94.82% and Brier error was 0.07868. See the [calibration plot](figures/url_calibration.png).
- **Email.** The dataset combines phishing and spam. We recomputed the link flag from the same text the scanner uses. We dropped repeated text and removed 16 test records matching training text. We used 160,326 training and 40,071 test messages. Word and word-pair TF-IDF plus a one-hot link flag feed a linear SVM with C = 0.5. Held-out ROC-AUC was 99.84% and Brier error was 0.01293.
- **Limitations.** Both test partitions have appeared in earlier experiments. They cannot establish accuracy on a new inbox or current traffic. Homepage formatting, email templates, collection source and similar messages can still bias results. A model score describes patterns learned from the dataset. Guardian considers additional evidence.

## Offline Guardian decisions

We applied the current classifiers and rules to 39,422 held-out messages that met API length limits. They contained 14,865 distinct normalized links checked offline. The last column includes low-risk wording with a separate reminder to verify links.

| Dataset label | High Risk | Caution | Lower risk |
|---|---:|---:|---:|
| Legitimate | 191 | 3,715 | 17,137 |
| Phishing or spam | 17,779 | 354 | 246 |

Of 21,043 genuine messages, 0.91% were called High Risk and 17.65% received Caution. Of those cautions, 3,590 involved a detected link. Using the previous rule that warned on every uncertain link with these same models gave 8,165 cautions on genuine email. The new rule reduced those cautions by 4,450 while placing 30 additional phishing or spam messages in the lower-risk group. Always verify an unfamiliar link separately.

### Unseen URL checks

We excluded domain groups present anywhere in normalized PhiUSIIL from a convenience sample of public institutional and software sites. We assumed the remaining homepages were legitimate. We checked strings offline without visiting sites. Synthetic cases used 16 words with the suffixes `-library.test` and `-verify-account.test/login`. The suspicious examples used HTTP.

| Sample | ML positive | Guardian Safe | Caution | High Risk |
|---|---:|---:|---:|---:|
| 37 public pages | 2 | 30 | 7 | 0 |
| 16 neutral synthetic names | 0 | 0 | 16 | 0 |
| 16 suspicious synthetic names | 16 | 0 | 0 | 16 |

These small sets test specific patterns. Synthetic examples are easy to recognize and do not measure detection of real attacks. Public names can appear in Tranco. The scanner cannot verify ownership or page content from the address.

## Why the old scores were misleading

### Reproduction and causes

| Input or issue | Original result | Local release |
|---|---|---|
| https://google.com | 100% / Safe | 57.82% / Caution |
| https://github.com | 100% / Safe | 50.53% / Caution |
| https://example.com | 100% / Safe | 2.88% / Safe |
| Synthetic HTTP secure-verify-account.example.test/login | 100% / High Risk | 100.00% / High Risk |
| example.com with connection OSError | High Risk | Caution, unknown TLS and page |
| this is not a url | HTTP 200 / High Risk | HTTP 400 JSON |
| Hypothetical sites.google.com/view/example with strong model signal | Parent rank made it Safe | Caution. No page content was verified |
| Earlier HTTP 503 | Not reproduced | No authenticated server logs available. Cause unresolved |

The old scanner coerced values to strings, checked only length and accepted malformed hosts. SSL exceptions became false, which disabled the reputation override and exposed the saturated classifier verdict. The old rule tested the parent rank before considering model disagreement or shared hosting. The old explanation repeated global tree split counts and labeled every feature safe.

### Layer 2 investigation

The clean CSV uses is_malicious = 1 minus label. The old training script removed IDs, raw strings, label and URLSimilarityIndex, then used a stratified 80/20 row split (seed 42). StandardScaler on 49 numeric fields and unknown-tolerant one-hot encoding on TLD produced 712 inputs. The tuned saved LightGBM has 250 estimators, 31 leaves and learning rate 0.1. Feature names and order matched the saved stats. Classes were [0,1] with phishing at index 1. The serialized pipeline applied preprocessing. No reversed label or omitted scaler was found.

All 134,850 legitimate records start with https://www. and none has a path slash after the host. Only 2.43% of positives have that prefix. Every legitimate row has at least one subdomain in the source encoding. Old inference counted scheme letters and punctuation differently, approximated character continuation, used a constant URLCharProb and dataset-based TLD statistics. It initialized missing page fields from global medians to satisfy the full schema. For Google this invented 431 lines, 12 self references and a perfect URL/title match. A limited HTML sample cannot recover the training definitions, redirects or complete page.

The three bare domains scored about 0.999999424 and the synthetic case about 0.999927 before percentage rounding. For Google, per-row LightGBM logit contributions included +11.43 for subdomain count, +5.98 for letter ratio and +3.63 for other special characters. Median line count and self references actually contributed about -2.29 and -2.01. Rounding hid the remaining differences.

On the first 1,000 legitimate rows of the original seeded test split, the saved model flagged 0 original rows, 0 with only LineOfCode onward replaced by medians, 1,000 with the full old offline reconstruction, and 361 with real page fields restored to reconstructed rows. This controlled check implicates URL reconstruction and its interaction with missing page features. Medians alone did not explain the failure.

### Original data split

Original URL data had zero exact duplicate strings. Of 235,370 rows, 23 failed normalization. Among valid rows there were 12 repeated normalized URLs and 59,845 repeated domain groups beyond first occurrences. The original split shared 2,894 groups. Model selection also reused test results. Dataset-wide engineered probabilities may convey corpus information. Their provenance is insufficient to certify a leakage-free evaluation.

## Operations, security and QA

- JSON input only. Bare domains default to HTTPS. Maximum URL length 2,048, subject 300, body 10,000, combined minimum 10 and request ceiling 128 KiB. Up to five distinct regex link candidates are considered. Disguised links, nested parentheses, attachments and bare domains in email may be missed. Failed URL models leave embedded links unassessed.
- Live checks block literal IPs, local names, mixed/nonpublic DNS answers and nondefault ports. The connection uses a validated public IPv4 address with original Host and TLS hostname. No redirects, proxy fallback, script execution or compressed bodies. At most 100 KiB per body. RDAP redirect responses and IPv6-only destinations remain unknown. See [OWASP SSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
- Two-second socket timeouts and four seconds of shared live wait per scan. Up to two 2.5-second optional provider waits. Six bounded background slots per process. OS DNS or slow calls can outlive the caller. Enforce outbound firewall restrictions too. Rate limits are 30 scan calls per observed client IP per minute per process. Shared proxies may share a quota. Use a shared gateway limit for multiple workers.
- Guardian decides the tier. If requested, an LLM selects one of two predefined explanations using the score and rule summary. The app tries local Ollama first. An optional external service requires GUARDIAN_CHAT_URL, GUARDIAN_CHAT_MODEL and GUARDIAN_CHAT_TOKEN in the server environment. The rules work independently. Live checks and LLM advice default to off.
- The server receives submitted inputs. New browser history summaries omit paths, queries and subjects. Clear old history to remove older entries. Keep debug and request-body logging off. A live request may activate a tracking or single-use URL.

### Local verification

Flask checks covered valid samples, malformed inputs, both classifiers, link extraction, a missing model, one million Tranco entries, failed DNS, blocked destinations, successful simulated live checks and simulated LLM success and failure. Headless Chromium checked all four pages at 320, 390 and 1320 pixels, both themes, scanner validation, sample scans, dashboard metrics and mobile navigation. No real external advice service or suspicious page was contacted during these checks.

We ran 1,000 local Flask test-client scans with DNS and socket calls blocked. Cases included long inputs, five links, normal messages, synthetic suspicious inputs and invalid requests. All 700 valid requests returned HTTP 200 and all 300 invalid requests returned HTTP 400. The 95th percentile measures successful requests only.

| Threads | Requests | Requests per second | 95th percentile |
|---:|---:|---:|---:|
| 1 | 100 | 79.9 | 53 ms |
| 4 | 300 | 90.5 | 199 ms |
| 12 | 600 | 86.3 | 664 ms |

In a separate 60-request burst from one simulated client, 30 succeeded and 30 received HTTP 429. These measurements exclude web server overhead, external requests and hosting limits. The cause of the reported hosted HTTP 503 remains unknown without logs.

### Files and folders

- Training now lives in notebooks 03 and 04 in `src/eda/`. Notebooks 01 and 02 and original inputs were preserved. Superseded training scripts and comparison notebooks were removed.
- Flask uses `app.py`, `src/ml/inputs.py`, `url_features.py`, `url_intel.py` and `guardian_llm.py`. Active artifacts are in `output/ml_data/`. Older artifacts are in `output/archive/`.
- The four pages under `frontend/` use `assets/styles/main.css`, `assets/js/charts.js` and `assets/js/theme-neural.js`. The dashboard reads metrics from the API.
- See `README.md`, `requirements.txt` and `requirements-deploy.txt` for setup. The standalone QA scripts and deployment archive were removed after verification.

## PythonAnywhere procedure after approval

1. Save the current Web tab settings, static mappings and WSGI file for rollback. Use a fresh directory and environment. The following assumes the mithun121 account with Python 3.13 available. The Web tab interpreter must match the virtualenv. See [PythonAnywhere Flask setup](https://help.pythonanywhere.com/pages/Flask/).
2. Create /home/mithun121/shield-release-1 via Files and upload app.py, requirements-deploy.txt, frontend/, reports/figures/, src/ml/*.py and output/ml_data/{metrics.json,url_best.pkl,email_best.pkl,tranco_top1m.zip}, preserving their relative paths. In a Bash console run

```bash
cd /home/mithun121/shield-release-1
mkvirtualenv --python=/usr/bin/python3.13 shield-release-1
python -m pip install -r requirements-deploy.txt
python -m pip check
python -c "from app import app; print(app.test_client().get('/api/metrics').status_code)"
```

3. Continue only when the dependency check passes and metrics returns 200. Set Web source and working directory to /home/mithun121/shield-release-1 and Virtualenv to /home/mithun121/.virtualenvs/shield-release-1. Update any old /assets/ or /figures/ mappings to the new frontend/assets/ and reports/figures/ directories or let Flask serve them. Never expose the project root as static files.
4. In the Web tab WSGI file use

```python
import sys
sys.path.insert(0, "/home/mithun121/shield-release-1")
from app import app as application
```

5. Leave provider secrets unset by default. Reload through the Web tab only after approval. Verify /, /scanner, /dashboard and /api/metrics. Expect URL hash prefix 1b53ac75e45d, email c244c6a23565, and the active matrices at the top of this report. Scan example.com with all optional checks off, then verify malformed text yields HTTP 400 in the API. Check a normal email and the built-in synthetic sample offline.
6. On a 503 correlate the timestamp and path across access, error and server logs. Check WSGI import errors, manifest and package mismatch, worker memory or timeout and platform limits. The previous app eagerly loaded all artifacts at import and could perform sequential network waits across five links. These are hypotheses only. A JSON classifier error identifies the new app's controlled failure path. A platform error requires host logs. [PythonAnywhere free accounts restrict outbound internet](https://help.pythonanywhere.com/pages/403ForbiddenError/), so direct pinned connections can fail. Keep checks offline on restricted hosts.
7. For rollback restore the saved WSGI file, working directory, static mappings and original virtualenv, then reload. No training or data migration is necessary.
