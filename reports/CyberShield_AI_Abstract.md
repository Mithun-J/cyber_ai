# CyberShield-AI
**Explainable Multi-Modal Cyber Threat Detection and Fraud Intelligence Platform**  
**ABSTRACT**

---

### 1. Project and Team Details
- **Project Title:** CyberShield-AI – Explainable Multi-Modal Cyber Threat Detection and Fraud Intelligence Platform.
- **Team Members:** Mithun J, Sharon Sell Norbert, Adharsh Anil.

### 2. Domain Selection
- **Selected Domain:** Cybersecurity Analytics, Threat Intelligence, and Financial Fraud Detection.
- **Industry / Business Context:** Financial institutions, enterprises, e-commerce platforms, and security operations centers (SOCs) rely on continuous monitoring across web links, corporate email, network traffic, and payment transactions. Automated machine-learning triage paired with clear feature explanations can help analysts identify malicious activity earlier and prioritize incident response.

### 3. Problem Identification
- **Problem:** Organizations face concurrent threats across multiple channels, including phishing URLs, deceptive emails, botnet-infected network hosts, and fraudulent financial transactions. Reviewing massive volumes of alerts manually is impractical, and conventional black-box alerts often omit why an item was flagged.
- **Why it is important:** Early, interpretable detection across web, email, network, and transaction vectors minimizes credential compromise, downtime, and financial loss.
- **Impact on the business:**
  – Financial losses from phishing, payment card fraud, and account takeover.
  – Network downtime, malware spread, and botnet command-and-control compromise.
  – Alert fatigue and inefficient allocation of security analyst time.

### 4. Dataset Details
- **Datasets Selected (5 Real-Origin Public Datasets):**
  1. **PhiUSIIL Phishing URL Dataset** (UCI ML Repository ID `967`, CC BY 4.0) — `235,795` raw rows × `56` columns (`235,370` after URL deduplication; `54` URL and webpage features). Link: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
  2. **MURL V2 Malicious URL Dataset** (Mendeley Data DOI `10.17632/5fk24y4xmg.2`, CC BY 4.0) — `783,705` raw URLs (`783,702` clean across `benign`, `phishing`, `defacement`, `malware`, `spam`, and `exploit`; merged cleanly with PhiUSIIL into `1,017,906` unique URLs). Link: https://data.mendeley.com/datasets/5fk24y4xmg/2
  3. **Seven Phishing Email Datasets** (Hugging Face `puyang2025/seven-phishing-email-datasets`, real historical email corpora: `TREC-05/06/07`, `CEAS-08`, `Enron`, `Assassin`, `Ling`) — `203,017` raw rows × `8` columns (`200,964` clean deduplicated rows). Link: https://huggingface.co/datasets/puyang2025/seven-phishing-email-datasets
  4. **CTU-13 Botnet Traffic Dataset** (Stratosphere Lab, CTU Prague, CC-BY) — `19,976,700` raw bidirectional NetFlows across `13` captured scenarios (`728,561` unique labeled `Botnet` vs. `Normal` flows after removing unlabelled `Background` traffic and lab IP identifiers). Link: https://www.stratosphereips.org/datasets-ctu13
  5. **ULB Credit Card Fraud Detection Dataset** (OpenML ID `42175` / MLG-ULB, DbCL v1.0) — `284,807` anonymised European cardholder transactions × `31` features (`283,726` after deduplication; `473` fraudulent transactions, `0.1667%`). Links: https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud | https://www.openml.org/d/42175
- **Data Type:** Structured tabular telemetry (URL features, bidirectional NetFlows, PCA transaction vectors) and unstructured email text with verified authentic labels.

### 5. Proposed Data Analysis Approach
- **Aspects to analyse:** URL lexical and structural characteristics, email corpus distributions and length patterns, scenario-wise network protocol and traffic profiles, and extreme class imbalance in payment fraud.
- **Patterns, trends and anomalies to identify:**
  – Lookalike URL structures, length anomalies, and threat-category distributions.
  – Phishing and social-engineering language cues across diverse email corpora.
  – Abnormal botnet NetFlow durations, packet/byte ratios, and port behavior.
  – Statistical anomalies in transaction amounts and PCA components (`V1–V28`).
- **Techniques:**
  – Unified ETL, data cleaning, schema standardization, cross-source URL deduplication, and Exploratory Data Analysis (EDA) in Python/Jupyter notebooks.
  – Supervised binary and multiclass classification (`Scikit-learn`, `XGBoost`, `LightGBM`, `TF-IDF`, `NLTK`) using leakage-aware splits and authentic class-weighting without synthetic oversampling (no SMOTE/ADASYN).
  – Evaluation via precision, recall, F1-score, ROC-AUC, precision-recall curves, and confusion matrices.
  – Explainable AI via SHAP and token-weight attributions, NetworkX threat relationship graphing, SQLite scan history, and an Ollama RAG security assistant.

### 6. Expected Business Benefits
- **Operations and efficiency:** Prioritize high-risk URLs, emails, network flows, and transactions quickly in one unified interface.
- **Cost and risk reduction:** Support earlier containment of phishing, botnet activity, and financial fraud.
- **Better decisions:** Provide transparent SHAP and feature-level evidence explaining every alert and balancing false positives against missed threats.
- **Operational reliability:** Track incident histories, graph relationships, and audit reports cleanly inside an academic prototype *(expected benefits prior to production deployment)*.

### 7. Expected Project Outcome
- Audited, deduplicated multi-modal datasets and documented ETL/EDA Jupyter notebooks.
- Modular Python classification pipelines and comparative evaluation benchmarks across all modules.
- Explainable predictions (SHAP feature attributions and token drivers) plus NetworkX threat graph visualization.
- Interactive Flask web dashboard for live scanning, scan history, Ollama AI security guidance, and downloadable reports.

### 8. Abstract Summary (150–250 Words)
CyberShield-AI is a data-driven cybersecurity decision-support platform designed to help organizations and security analysts detect multi-vector cyber threats and prioritize incident investigations. Sophisticated phishing websites, deceptive emails, automated botnet traffic, and fraudulent financial transactions create substantial operational and financial risk, while manual log review is slow and black-box alerts provide limited insight. The project uses five publicly available benchmark datasets: PhiUSIIL and MURL V2 for URL phishing and threat-category classification, Seven Phishing Email Datasets for email analysis, CTU-13 captured campus NetFlow scenarios for botnet detection, and the ULB Credit Card Fraud dataset for anonymised transaction monitoring. The methodology applies leakage-aware preprocessing, deduplication across overlapping records, exploratory data analysis, and supervised machine-learning classification without synthetic oversampling. Models are compared using precision, recall, F1-score, ROC-AUC, precision-recall analysis, and scenario-aware validation. Explainable AI techniques using SHAP and token-level feature attributions clarify why specific indicators are flagged, paired with NetworkX relationship analysis and an interactive Flask dashboard. The expected outcome is an interpretable academic prototype supporting faster threat triage and transparent security reporting rather than replacing enterprise security infrastructure.
