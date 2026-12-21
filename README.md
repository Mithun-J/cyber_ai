# CyberShield-AI — Phishing URL & Email Detection Platform

**ICTAK Data Science & Analytics (DSA) Main Project**  
**Team Members:** Mithun J, Sharon Sell Norbert, Adharsh Anil

---

## Project Structure (URL + Email Only)

```
CyberShield-AI/
│
├── app.py                            <- Minimal Flask server (3-tier risk: Safe / Suspicious / High Risk)
├── requirements.txt                  <- Active Python dependencies
├── .gitignore                        <- Ignores large datasets, caches & logs
├── raw_data/
│   ├── url/                          <- PhiUSIIL (235,795) + MURL V2 (783,705)
│   └── email/                        <- Seven Phishing Email Parquet splits (203,017)
├── output/
│   ├── urls_phiusiil_clean.csv       <- 235,370 x 57
│   ├── urls_murl_clean.csv           <- 783,702 x 4
│   ├── urls_merged_binary_clean.csv  <- 1,017,906 x 3 (URL training source)
│   ├── emails_clean.csv              <- 200,437 x 7 (Email training source)
│   ├── previews/                     <- Only trained clean previews (urls_merged & emails)
│   ├── raw_previews/                 <- All 3 raw dataset previews (phiusiil, murl_v2, email)
│   └── ml_data/                      <- Winning models only (url_model.pkl, email_model.pkl, metrics.json)
├── src/
│   ├── eda/                          <- 01_ETL_Pipeline.ipynb & 02_EDA_Analysis.ipynb
│   └── ml/
│       ├── url_features.py           <- Shared URL normalizer + 20 lexical URL clues
│       ├── train_url.py              <- Compares 5 algorithms on Merged URLs -> saves best
│       └── train_email.py            <- Compares 5 algorithms on Emails -> saves best
├── reports/
│   ├── CyberShield_AI_Abstract.md    <- Markdown abstract source
│   ├── docs/Team 4 Abstract.pdf      <- Abstract PDF
│   └── figures/                      <- 16 EDA plots + 5 ML evaluation plots
└── frontend/
    ├── index.html                    <- Clean URL / Email / Model Metrics web UI
    └── assets/styles/main.css        <- Minimal responsive stylesheet (3-tier risk colors)
```

---

## Winning Models (Each Selected From 5 Algorithms)

- **URL Model (`Merged: PhiUSIIL + MURL V2`, normalized):** **`XGBoost`** — **`17/18`** real-world unseen URLs (`83.83%` test Acc, `80.85%` F1, `91.81%` ROC-AUC).
- **Email Model (`Seven Phishing Email Datasets`, `200,437` rows):** **`Linear SVM (Calibrated)`** — **`98.32%`** test Acc, **`98.18%`** F1, **`99.84%`** ROC-AUC.

## How to Run

```bash
pip install -r requirements.txt
python app.py
# Open: http://127.0.0.1:5000
```
