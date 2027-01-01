# CyberShield-AI
**Phishing URL and Email Detection Platform with Layered Evidence Verification**
**ABSTRACT**

---

### 1. Project and Team Details
- **Project Title:** CyberShield-AI - Phishing URL and Email Detection Platform.
- **Programme:** ICTAK Data Science & Analytics Main Project.
- **Team Members:** Mithun J, Sharon Sell Norbert, Adharsh Anil.

### 2. Domain Selection
- **Selected Domain:** Cybersecurity Analytics and Phishing Defense.
- **Business Context:** Individuals, students, and organizations frequently receive deceptive links and spoofed emails. Automated triage paired with clear rule-based explanations helps users pause before clicking malicious links without uploading private content to third-party scanning services by default.

### 3. Problem Statement and Objectives
- **Problem:** Phishing URLs and emails rely on subtle lookalike domains, urgent wording, and embedded links. Manual review is error-prone, and black-box probability scores alone often fail to explain why a link should be trusted or reviewed (especially when domain popularity conflicts with URL patterns).
- **Objectives:**
  1. Clean, deduplicate, and audit two real-world public phishing datasets without synthetic oversampling.
  2. Prevent data leakage by grouping related URL domains across train/calibration/test splits and removing duplicate email texts across splits.
  3. Compare classical ML classifiers using cross-validation and probability calibration, keeping only the winning pipeline per task.
  4. Combine offline Tranco Top 1 million reputation, ML scores, optional SSRF-safe live checks, and transparent Layer 3 Guardian rules inside a Flask web application.

### 4. Final Dataset Details (2 Active Public Datasets + 1 Reputation List)
1. **PhiUSIIL Phishing URL Dataset** (UCI ML Repository ID `967`, CC BY 4.0)
   - `235,370` source rows -> `219,020` unique normalized hosts after deduplication and conflicting-label removal (`141,707` train / `24,255` calibration / `53,058` held-out test; `0` overlapping domain groups).
   - Modeled with `40,050` features (character TF-IDF on host, one-hot encoded TLD, and 10 numeric lexical/sensitive-term signals extracted identically in training and Flask).
2. **Seven Phishing Email Datasets** (Hugging Face `puyang2025/seven-phishing-email-datasets`: `TREC-05/06/07`, `CEAS-08`, `Enron`, `Assassin`, `Ling`)
   - `200,437` source rows -> `200,397` unique email texts (`160,326` train / `40,071` held-out test).
   - Modeled with `20,002` features (word and word-pair TF-IDF + one-hot encoded `urls` link indicator).
3. **Tranco Top 1 Million Ranking Archive** (`tranco-list.eu`, stored locally as `output/ml_data/tranco_top1m.zip`)
   - Used offline by Layer 1 for exact-host and parent-domain popularity lookup.

### 5. Methodology and Final Model Results
Each task compares Logistic Regression, Linear SVM, and Multinomial Naive Bayes across two settings using 3-fold cross-validation scored by phishing F1. Winning pipelines are sigmoid-calibrated and verified with SHA-256 fingerprints at app startup.

| Task | Winning Pipeline | Accuracy | Precision | Recall | F1 Score | ROC-AUC | Brier | Test Rows |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **URL** | Logistic Regression (`C = 5.0`, calibrated) | **89.89%** | 95.44% | 83.37% | 88.99% | 94.82% | 0.07868 | 53,058 |
| **Email** | Linear SVM (`C = 0.5`, calibrated) | **98.34%** | 98.07% | 98.32% | 98.20% | 99.84% | 0.01293 | 40,071 |

### 6. System Architecture and Delivery
- **Layer 1 (Reputation & Optional Live Checks):** Offline Tranco Top 1M lookup plus optional read-only, SSRF-hardened DNS/TLS/RDAP/title checks (off by default).
- **Layer 2 (ML Classifiers):** Shared preprocessing/inference pipelines (`url_best.pkl` and `email_best.pkl`) using the exact same feature extraction functions as the training notebooks.
- **Layer 3 (Guardian Verdict):** Deterministic rules combining reputation, model score, embedded link scans (up to 5 links per email), and warning signs into Safe, Caution / Needs Review, or High Risk. Optional constrained LLM advice (local Ollama or configured HTTPS endpoint) only selects between two prewritten explanations and never overrides the verdict.
- **Web Interface:** 4-page pure HTML/CSS/JS + Flask application (`Home`, `Scanner`, `Dashboard`, `Team`) with local-only browser scan history (up to 50 summaries), dual themes (`Stark` and `Doom`), and live hosting on PythonAnywhere (`https://mithun121.pythonanywhere.com/`).

### 7. Limitations
- Tranco popularity measures traffic, not page authenticity.
- Both held-out test partitions were used during earlier iterative experiments and cannot guarantee accuracy on unseen future attacks.
- Live checks are off by default, block private/non-standard endpoints, and cannot execute JavaScript or follow redirects.
- This is an academic decision-support prototype, not a replacement for enterprise email/web security controls.
