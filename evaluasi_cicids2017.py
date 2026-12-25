"""Evaluasi Random Forest + SHAP pada CIC-IDS2017 (BENIGN, BRUTE_FORCE, PORT_SCAN).

Unduh MachineLearningCSV.zip dari https://www.unb.ca/cic/datasets/ids-2017.html,
lalu ekstrak berkas CSV hari Selasa dan Jumat (PortScan) ke data/cicids2017/.

    pip install -r requirements-eksperimen.txt
    python evaluasi_cicids2017.py data/cicids2017

Skrip ini eksperimen terpisah. Fitur flow CIC-IDS2017 berbeda dari 5 fitur pipeline,
jadi model hasilnya tidak dipakai oleh API.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

PETA = {"BENIGN": "BENIGN", "FTP-Patator": "BRUTE_FORCE", "SSH-Patator": "BRUTE_FORCE",
        "PortScan": "PORT_SCAN"}
MAKS_PER_KELAS = 20000


def muat(folder: str) -> pd.DataFrame:
    berkas = sorted(Path(folder).rglob("*.csv"))
    if not berkas:
        sys.exit(f"Tidak ada CSV di {folder}. Lihat petunjuk di awal skrip.")
    bagian = []
    for f in berkas:
        df = pd.read_csv(f, encoding="latin-1", low_memory=False)
        df.columns = df.columns.str.strip()
        if "Label" not in df.columns:
            sys.exit(f"Kolom Label tidak ada di {f.name}")
        df = df[df["Label"].isin(PETA)]
        bagian.append(df)
        print(f"{f.name}: {len(df)} baris dipakai")
    return pd.concat(bagian, ignore_index=True)


def main() -> None:
    df = muat(sys.argv[1] if len(sys.argv) > 1 else "data/cicids2017")
    y = df["Label"].map(PETA)
    # Port tujuan dan identitas dibuang agar model tidak menghafal jalan pintas.
    buang = ["Label", "Destination Port", "Source Port", "Flow ID", "Source IP",
             "Destination IP", "Timestamp"]
    X = df.drop(columns=buang, errors="ignore").apply(pd.to_numeric, errors="coerce")
    data = X.replace([np.inf, -np.inf], np.nan).assign(kelas=y).dropna().drop_duplicates()
    data = pd.concat([g.sample(min(len(g), MAKS_PER_KELAS), random_state=42)
                      for _, g in data.groupby("kelas")])
    jumlah = data["kelas"].value_counts().to_dict()
    print("Jumlah per kelas:", jumlah)
    if len(jumlah) < 3:
        sys.exit("Ketiga kelas harus ada. Pastikan CSV Selasa dan Jumat PortScan tersedia.")

    X, y = data.drop(columns="kelas"), data["kelas"]
    Xl, Xu, yl, yu = train_test_split(X, y, test_size=0.3, stratify=y, random_state=42)
    model = RandomForestClassifier(n_estimators=100, max_depth=8, random_state=42, n_jobs=-1)
    model.fit(Xl, yl)
    pred = model.predict(Xu)

    laporan = classification_report(yu, pred, output_dict=True, zero_division=0)
    print(classification_report(yu, pred, digits=4, zero_division=0))
    label = list(model.classes_)
    cm = confusion_matrix(yu, pred, labels=label)
    b = label.index("BENIGN")
    fpr = 1 - cm[b, b] / cm[b].sum()

    contoh = Xu.sample(min(200, len(Xu)), random_state=42)
    sv = shap.TreeExplainer(model).shap_values(contoh)
    sv = np.stack(sv, axis=-1) if isinstance(sv, list) else sv
    penting = pd.Series(np.abs(sv).mean(axis=(0, 2)), index=X.columns).nlargest(5)
    print("Confusion matrix", label, "\n", cm)
    print(f"FPR: {fpr:.4f}\n5 fitur teratas (SHAP):\n{penting.round(4).to_string()}")

    Path("hasil_cicids2017.json").write_text(json.dumps({
        "jumlah_per_kelas": jumlah, "laporan": laporan, "label": label,
        "confusion_matrix": cm.tolist(), "fpr": float(fpr),
        "shap_top5": penting.to_dict()}, indent=2))
    print("Tersimpan di hasil_cicids2017.json")


if __name__ == "__main__":
    main()
