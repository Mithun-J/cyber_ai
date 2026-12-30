# CyberShield-AI

ICTAK Data Science & Analytics project by Mithun J, Sharon Sell Norbert and Adharsh Anil.

CyberShield checks a URL or an email for phishing. The dashboard shows the two selected models. The notebooks contain the full comparisons, tuning and evaluation.

## Run the app

Use Python 3.13 in a virtual environment. Open the CyberShield-AI folder in your IDE and run these commands in its terminal.

```bash
python -m pip install -r requirements-deploy.txt
python app.py
```

Open http://127.0.0.1:5000. Try the scanner samples with the optional checks off. The default scan needs no API key. The Flask server receives the submitted text. Remove sensitive information first. Browser history stores up to 50 summaries and can be cleared on the dashboard.

## Work through the project in your IDE

Install the notebook dependencies with `python -m pip install -r requirements.txt`. Select that Python environment in the IDE's Jupyter notebook editor. Run each notebook from top to bottom.

1. [ETL](src/eda/01_ETL_Pipeline.ipynb) reads the PhiUSIIL CSV and three email Parquet files in `raw_data/`. It produces `output/urls_phiusiil_clean.csv` and `output/emails_clean.csv`. Full datasets stay local.
2. [EDA](src/eda/02_EDA_Analysis.ipynb) explores the cleaned data.
3. [URL training](src/eda/03_URL_Model_Training.ipynb) keeps related hosts together when splitting the data and exports `url_best.pkl`.
4. [Email training](src/eda/04_Email_Model_Training.ipynb) excludes repeated text, trains the email classifier and exports `email_best.pkl`.

Each training notebook compares logistic regression, linear SVM and Multinomial Naive Bayes. It tries two settings per algorithm and chooses the highest average phishing F1 over three validation folds. It then calibrates the winner and evaluates it on held-out examples.

| Task | Winner | Accuracy | Phishing F1 | Test examples |
|---|---|---:|---:|---:|
| URL | Logistic regression, C = 5 | 89.89% | 88.99% | 53,058 |
| Email | Calibrated linear SVM, C = 0.5 | 98.34% | 98.20% | 40,071 |

Both notebooks save the model and update the shared `output/ml_data/metrics.json`. Run them one at a time. The last cell provides file links. The files are also available in the IDE file explorer. Restart Flask after exporting. Load only trusted models. The app checks file fingerprints and the scikit-learn version against the metrics.

## How a scan works

1. **Reputation.** The [Tranco Top 1 million](https://tranco-list.eu/) ZIP in `output/ml_data/` ranks popular domains. The scanner looks up the exact host and its parent separately. Popularity cannot authenticate a specific page. Optional live checks can disclose a domain or request a URL including its query.
2. **Prediction.** The URL model uses hostname patterns, domain endings and address features. The email model uses words, word pairs and a link indicator. The scanner checks up to five distinct links in an email.
3. **Guardian.** Rules combine the score and available evidence. Conflicts can cause a Caution result. Optional LLM advice selects an explanation using a score and rule summary. The verdict stays with the rules. A low score cannot establish who sent a message.

## API

Send a JSON object to `POST /api/scan-url` with a string `url`, or to `POST /api/scan-email` with `subject` and/or `body`. The options `live_check` and `use_llm` are booleans and default to false.

- `phishing_probability` is the classifier percentage. `ml_pred` uses a 50% cutoff.
- `layer1_intel` describes URL evidence. Email results include `extracted_urls` and `skipped_links`.
- `layer3_guardian` explains the final `prediction` and `risk_tier`. Check for warnings even when `is_malicious` is zero.
- `GET /api/metrics` returns the two winners' results.

See the [scan audit](reports/SCAN_AUDIT.md) for false alarms, limitations, stress tests and deployment steps. Older artifacts in `output/archive/` are kept for reference. Flask only loads the current files from `output/ml_data/`.
