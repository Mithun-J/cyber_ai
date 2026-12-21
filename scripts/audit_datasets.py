"""
Phase 1 Complete Raw Dataset Auditor (`scripts/audit_datasets.py`)

Audits the 5 approved raw datasets inside raw_data/:
  1. PhiUSIIL (URL Binary Phishing)
  2. MURL V2 (URL Multiclass Category)
  3. Seven Phishing Email Datasets (Parquet)
  4. CTU-13 (13 Botnet NetFlow Scenarios)
  5. ULB Credit Card Fraud Detection
"""

from __future__ import annotations

import json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw_data"
REPORTS = ROOT / "reports" / "docs"
REPORTS.mkdir(parents=True, exist_ok=True)


def inspect_dataframe(
    name: str,
    df: pd.DataFrame,
    file_bytes: int,
    target_col: str | None = None,
    source: str = "",
    licence: str = "",
    authenticity: str = "",
    ml_task: str = "",
    dedup_subset: list[str] | None = None,
) -> dict:
    null_map = {str(k): int(v) for k, v in df.isna().sum().items() if int(v) > 0}
    dups = int(df.duplicated(subset=dedup_subset).sum()) if dedup_subset else int(df.duplicated().sum())
    info = {
        "dataset": name,
        "rows": int(df.shape[0]),
        "columns": int(df.shape[1]),
        "column_names": [str(c) for c in df.columns],
        "dtypes": {str(k): str(v) for k, v in df.dtypes.items()},
        "total_missing_cells": int(df.isna().sum().sum()),
        "missing_by_column": null_map,
        "duplicate_rows": dups,
        "file_size_mb": round(file_bytes / (1024 * 1024), 2),
        "memory_usage_mb": round(float(df.memory_usage(deep=True).sum() / (1024 * 1024)), 2),
        "source": source,
        "licence": licence,
        "authenticity": authenticity,
        "recommended_ml_task": ml_task,
    }
    if target_col and target_col in df.columns:
        vc = df[target_col].value_counts(dropna=False)
        info["target_column"] = target_col
        info["unique_labels"] = [str(k) for k in vc.index]
        info["class_distribution"] = {str(k): int(v) for k, v in vc.items()}
    return info


def main() -> None:
    audits = {}

    p_phi = RAW / "url" / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv"
    if p_phi.exists():
        df = pd.read_csv(p_phi)
        audits["PhiUSIIL"] = inspect_dataframe(
            "PhiUSIIL Phishing URL Dataset",
            df,
            p_phi.stat().st_size,
            target_col="label",
            source="UCI ML Repository ID 967",
            licence="CC BY 4.0",
            authenticity="Real-world collected data",
            ml_task="Binary URL phishing classification (1=Legitimate, 0=Phishing)",
            dedup_subset=["URL"],
        )

    p_murl = RAW / "url" / "murl_v2" / "Malicious URL Detection.csv"
    if p_murl.exists():
        df = pd.read_csv(p_murl, low_memory=False)
        audits["MURL_V2"] = inspect_dataframe(
            "MURL V2 Malicious URL Dataset",
            df,
            p_murl.stat().st_size,
            target_col="type",
            source="Mendeley Data DOI 10.17632/5fk24y4xmg.2",
            licence="CC BY 4.0",
            authenticity="Real-world collected data",
            ml_task="Multiclass & binary malicious URL classification",
            dedup_subset=["url"],
        )

    p_seven_dir = RAW / "email" / "seven_phishing_email"
    pq_files = sorted(p_seven_dir.glob("*.parquet"))
    if pq_files:
        df_all = pd.concat([pd.read_parquet(f) for f in pq_files], ignore_index=True)
        total_bytes = sum(f.stat().st_size for f in pq_files)
        audits["Seven_Phishing_Email"] = inspect_dataframe(
            "Seven Phishing/Spam Email Datasets (Parquet)",
            df_all,
            total_bytes,
            target_col="label",
            source="Hugging Face (puyang2025/seven-phishing-email-datasets)",
            licence="Other (Mixed component licences: Assassin, CEAS-08, Enron, Ling, TREC-05/06/07)",
            authenticity="Real-world collected data",
            ml_task="Binary email phishing/spam classification (respect dataset_name audit)",
            dedup_subset=["text"],
        )
        if "dataset_name" in df_all.columns:
            audits["Seven_Phishing_Email"]["source_subdatasets"] = {
                str(k): int(v) for k, v in df_all["dataset_name"].value_counts().items()
            }

    p_ctu_dir = RAW / "network" / "ctu13"
    binetflows = sorted(p_ctu_dir.rglob("*.binetflow"))
    if binetflows:
        total_rows = 0
        total_nulls = 0
        total_dups = 0
        total_bytes = sum(f.stat().st_size for f in binetflows)
        total_mem = 0.0
        col_names: list[str] = []
        dtypes_map: dict[str, str] = {}
        null_by_col: dict[str, int] = {}
        raw_label_nunique_set: set[str] = set()
        family_counts = {"Botnet": 0, "Normal": 0, "Background": 0, "Other": 0}
        scenario_rows: dict[str, int] = {}

        for bf in binetflows:
            sc_id = bf.parent.name
            sc_count = 0
            for chunk in pd.read_csv(bf, chunksize=250_000, low_memory=False):
                if not col_names:
                    col_names = [str(c) for c in chunk.columns]
                    dtypes_map = {str(k): str(v) for k, v in chunk.dtypes.items()}
                sc_count += len(chunk)
                total_rows += len(chunk)
                total_nulls += int(chunk.isna().sum().sum())
                total_dups += int(chunk.duplicated().sum())
                total_mem += float(chunk.memory_usage(deep=True).sum() / (1024 * 1024))
                for k, v in chunk.isna().sum().items():
                    if int(v) > 0:
                        null_by_col[str(k)] = null_by_col.get(str(k), 0) + int(v)
                if "Label" in chunk.columns:
                    lbls = chunk["Label"].astype(str)
                    raw_label_nunique_set.update(lbls.unique().tolist())
                    lower_l = lbls.str.lower()
                    b_cnt = int(lower_l.str.contains("botnet", regex=False).sum())
                    n_cnt = int((~lower_l.str.contains("botnet", regex=False) & lower_l.str.contains("normal", regex=False)).sum())
                    bg_cnt = int((~lower_l.str.contains("botnet", regex=False) & ~lower_l.str.contains("normal", regex=False) & lower_l.str.contains("background", regex=False)).sum())
                    o_cnt = len(chunk) - b_cnt - n_cnt - bg_cnt
                    family_counts["Botnet"] += b_cnt
                    family_counts["Normal"] += n_cnt
                    family_counts["Background"] += bg_cnt
                    family_counts["Other"] += o_cnt
            scenario_rows[f"Scenario_{sc_id} ({bf.name})"] = sc_count

        audits["CTU_13"] = {
            "dataset": f"CTU-13 Botnet Traffic ({len(binetflows)} scenarios)",
            "rows": total_rows,
            "columns": len(col_names),
            "column_names": col_names,
            "dtypes": dtypes_map,
            "total_missing_cells": total_nulls,
            "missing_by_column": null_by_col,
            "duplicate_rows": total_dups,
            "file_size_mb": round(total_bytes / (1024 * 1024), 2),
            "memory_usage_mb": round(total_mem, 2),
            "source": "Stratosphere Lab, CTU Prague (mcfp.felk.cvut.cz)",
            "licence": "CC-BY (Garcia et al., 2014)",
            "authenticity": "Real malicious traffic captured in a controlled environment",
            "recommended_ml_task": "Binary & botnet-scenario network-flow classification",
            "target_column": "Label",
            "unique_raw_label_strings": len(raw_label_nunique_set),
            "class_distribution": family_counts,
            "scenario_row_counts": scenario_rows,
        }

    p_cc = RAW / "financial_fraud" / "credit_card_fraud" / "creditcard.csv"
    if p_cc.exists():
        df = pd.read_csv(p_cc)
        audits["Credit_Card_Fraud"] = inspect_dataframe(
            "ULB Credit Card Fraud Detection",
            df,
            p_cc.stat().st_size,
            target_col="Class",
            source="MLG-ULB / OpenML ID 42175 (Sept 2013 European cardholders)",
            licence="DbCL v1.0",
            authenticity="Anonymised real-world data",
            ml_task="Independent imbalanced binary financial fraud classification",
        )

    out_path = REPORTS / "raw_audit_metrics.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(audits, f, indent=2)

    for k, v in audits.items():
        print(f"{k:22s} | rows={v['rows']:,} | cols={v['columns']} | dups={v['duplicate_rows']:,} | nulls={v['total_missing_cells']:,} | MB={v['file_size_mb']}")
    print("FINAL_AUDIT_COMPLETE")


if __name__ == "__main__":
    main()
