# CyberShield-AI

Phishing URL and email detection web app built with Python, Flask, scikit-learn, LightGBM, HTML, CSS, and vanilla JavaScript.

ICTAK Data Science & Analytics (DSA) Main Project  
Team Members: Mithun J, Sharon Sell Norbert, Adharsh Anil

## Project Structure

```
CyberShield-AI/
├── app.py                        # Flask server (/, /scanner, /dashboard, API routes)
├── test.py                       # Basic check script for routes, models, and validation
├── requirements.txt              # Python packages needed to run the project
├── .gitignore                    # Excludes cache files and >100 MB raw datasets
├── output/
│   ├── ml_data/                  # Saved models (.pkl), Tranco list, stats, metrics.json
│   ├── previews/                 # 1,000-row previews of cleaned datasets
│   └── raw_previews/             # 1,000-row previews of raw datasets
├── src/
│   ├── eda/                      # 01_ETL_Pipeline.ipynb & 02_EDA_Analysis.ipynb
│   └── ml/
│       ├── url_features.py       # URL feature helpers and PhiUSIIL row builder
│       ├── url_intel.py          # Tranco Top 100k lookup and optional live SSL/RDAP checks
│       ├── guardian_llm.py       # Rule-based verdict (plus optional local Ollama support)
│       ├── train_url.py          # Trains & compares 6 algorithms on PhiUSIIL (57 cols)
│       ├── train_email.py        # Trains & compares 7 algorithms on 7 email datasets
│       └── tune_models.py        # GridSearchCV fine-tuning for winning models
├── reports/
│   ├── CyberShield_AI_Abstract.md
│   ├── docs/Team 4 Abstract.pdf
│   └── figures/                  # EDA and model evaluation plots
└── frontend/
    ├── index.html                # Landing hero page
    ├── scanner.html              # URL & Email scanner workbench
    ├── dashboard.html            # Merged DSA dashboard & Top 3 model benchmarks
    └── assets/
        ├── fonts/                # Self-hosted Sora and Plus Jakarta Sans
        ├── img/                  # Brand logo (logo.svg) and favicons (svg + ico)
        ├── js/                   # Theme switcher, neural canvas, SVG chart helpers
        └── styles/main.css       # Dark and light themes
```

## Winning Models

- **URL Model (`PhiUSIIL`, `235,370` rows, `49` scaled numeric + OHE `TLD` = `712` features):** `LightGBM` (`99.99%` accuracy, `99.99%` F1, `100.00%` ROC-AUC)
- **Email Model (`Seven Phishing Email Datasets`, `200,437` rows, `20,000` TF-IDF + OHE `urls` = `20,002` features):** `Linear SVM (Calibrated)` (`98.33%` accuracy tuned `C=0.5`, `98.20%` F1, `99.85%` ROC-AUC)

## How to Run on Any Laptop

```bash
git clone https://github.com/Mithun-J/cyber_ai.git
cd cyber_ai
pip install -r requirements.txt
python test.py
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

Note: Trained models (`url_model_phiusiil.pkl` and `email_model_ohe.pkl`), `tranco_top100k.csv`, `phiusiil_stats.json`, `metrics.json`, previews, and figures are included in this repo, so the web app runs immediately after cloning. Full raw/cleaned training CSV/Parquet files (`emails_clean.csv` = 347 MB, `train.parquet` = 176 MB) exceed GitHub's 100 MB per-file limit and are ignored in `.gitignore`; place them in `raw_data/` and `output/` only if you want to re-run ETL or retrain from scratch.
