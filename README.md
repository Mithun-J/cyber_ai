# CyberShield-AI — Phishing URL & Email Detection Platform

**ICTAK Data Science & Analytics (DSA) Main Project**  
**Team Members:** Mithun J, Sharon Sell Norbert, Adharsh Anil

---

## Project Structure (Minimal, Complete & End-to-End)

```
CyberShield-AI/
│
├── app.py                            <- Minimal Flask server (URL Scanner + Email Scanner + Live Metrics)
├── requirements.txt                  <- Python dependencies
├── raw_data/
│   ├── url/                          <- PhiUSIIL (235,795) + MURL V2 (783,705)
│   ├── email/                        <- Seven Phishing Email Parquet splits (203,017)
│   └── financial_fraud/              <- [BACKUP ONLY] ULB Credit Card Fraud (not active)
├── output/
│   ├── urls_phiusiil_clean.csv       <- 235,370 x 57 (EDA + bias audit)
│   ├── urls_murl_clean.csv           <- 783,702 x 4 (URL model training source)
│   ├── urls_merged_binary_clean.csv  <- 1,017,906 x 3
│   ├── emails_clean.csv              <- 200,437 x 7 (Email model training source)
│   ├── previews/ & raw_previews/     <- 1,000-row lightweight CSV previews
│   └── ml_data/                      <- url_model.pkl, email_model.pkl, metrics.json
├── src/
│   ├── eda/                          <- 01_ETL_Pipeline.ipynb & 02_EDA_Analysis.ipynb
│   └── ml/
│       ├── url_features.py           <- Shared URL normalizer + 20 plain-English URL features
│       ├── train_url.py              <- Trains & compares 3 URL classifiers (MURL V2 normalized)
│       └── train_email.py            <- Trains & compares 3 Email classifiers (TF-IDF + Linear SVM)
├── reports/
│   ├── docs/Team 4 Abstract.pdf      <- Abstract PDF
│   └── figures/                      <- 16 EDA plots + 5 ML evaluation plots
└── frontend/
    ├── index.html                    <- Clean URL / Email / Model Metrics web UI
    └── assets/styles/main.css        <- Minimal responsive stylesheet
```

---

## How to Run

```bash
# 1. Train models (already run; models saved in output/ml_data/)
python src/ml/train_url.py
python src/ml/train_email.py

# 2. Launch the web application
python app.py
# Open: http://127.0.0.1:5000
```

## Final Verified Test Metrics (`output/ml_data/metrics.json`)

- **URL Model (`MURL V2` normalized, `250,000` stratified rows, `50,000` test):** **Linear SVM (Calibrated)** — Accuracy **`91.17%`**, Precision **`90.65%`**, Recall **`89.55%`**, F1 **`90.09%`**, ROC-AUC **`97.10%`**.
  - *Key finding for viva:* Training raw `PhiUSIIL` URL strings hit `99.80%` only because `100%` of Safe rows start with `https://www.` and have zero `/` paths (it wrongly flagged `https://google.com` as phishing). Switching to normalized `MURL V2` fixed that shortcut bias (`https://google.com` and `https://www.google.com` both predict **Safe** at `3.2%` risk).
- **Email Model (`Seven Phishing Email Datasets`, `200,437` rows, `40,088` test):** **Linear SVM (Calibrated)** — Accuracy **`98.47%`**, Precision **`98.23%`**, Recall **`98.45%`**, F1 **`98.34%`**, ROC-AUC **`99.86%`**.
