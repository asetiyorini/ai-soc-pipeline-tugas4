"""Pengujian tambahan untuk ai_soc_pipeline_final.py (kode utama tidak diubah).
Jalankan di folder yang sama:  python evaluasi_tambahan.py
"""
import json, random, sys, time
import numpy as np
from sklearn.ensemble import RandomForestClassifier
import ai_soc_pipeline_final as p

CLASSES = ["BENIGN", "PORT_SCAN", "BRUTE_FORCE", "EVASION_SLOW_RATE"]
LEVELS = [0.0, 0.25, 0.5, 1.0]      # kelipatan simpangan baku tiap fitur
SEEDS = [1, 2, 3, 4, 5]
THRESHOLDS = [0.78, 0.85, 0.90, 0.95]
N = 1000                            # sampel per kelas


def noise_test():
    out = []
    for level in LEVELS:
        runs = []
        for seed in SEEDS:
            random.seed(1000 + seed)
            rng = np.random.default_rng(seed)
            X = np.array([p._generate_synthetic_sample(c) for c in CLASSES for _ in range(N)], float)
            y = np.repeat(CLASSES, N)
            X = np.clip(X + rng.normal(0, level * X.std(0), X.shape), 0, None)
            X[:, [1, 2]] = np.rint(X[:, [1, 2]])   # fitur hitungan tetap bilangan bulat
            proba = p.AI_MODEL.predict_proba(X)
            classes = p.AI_MODEL.classes_
            pred = classes[proba.argmax(1)]
            score = 1 - proba[:, list(classes).index("BENIGN")]
            atk, det = y != "BENIGN", pred != "BENIGN"
            tp, fp, fn, tn = (atk & det).sum(), (~atk & det).sum(), (atk & ~det).sum(), (~atk & ~det).sum()
            prec, rec = tp / (tp + fp), tp / (tp + fn)
            log = (pred == "BENIGN") | (score < 0.45)
            hitl = ~log & (score < 0.78)
            block = ~log & (score >= 0.78)
            runs.append([(pred == y).mean(), prec, rec, 2 * prec * rec / (prec + rec), fp / (fp + tn),
                         hitl.mean(), block[~atk].mean(), block[atk].mean()])
        m = np.mean(runs, 0)
        keys = ["akurasi_4kelas", "precision", "recall", "f1", "fpr", "porsi_hitl", "benign_terblokir", "serangan_terblokir"]
        out.append({"noise": level, **{k: round(float(v), 4) for k, v in zip(keys, m)}})
    return out


def analisis_ambang_dan_kelas(level=0.5):
    """Uji ambang blokir dan hasil per kelas pada satu tingkat noise (rata-rata lima seed)."""
    per_kelas, ambang = [], []
    for seed in SEEDS:
        random.seed(1000 + seed)
        rng = np.random.default_rng(seed)
        X = np.array([p._generate_synthetic_sample(c) for c in CLASSES for _ in range(N)], float)
        y = np.repeat(CLASSES, N)
        X = np.clip(X + rng.normal(0, level * X.std(0), X.shape), 0, None)
        X[:, [1, 2]] = np.rint(X[:, [1, 2]])
        proba = p.AI_MODEL.predict_proba(X)
        classes = p.AI_MODEL.classes_
        pred = classes[proba.argmax(1)]
        score = 1 - proba[:, list(classes).index("BENIGN")]
        per_kelas.append([[(pred[y == c] == c).mean(), (pred[y == c] != "BENIGN").mean()] for c in CLASSES])
        baris = []
        for t in THRESHOLDS:
            block = (pred != "BENIGN") & (score >= t)
            hitl = (pred != "BENIGN") & (score >= 0.45) & (score < t)
            baris.append([block[y == "BENIGN"].mean(), block[y != "BENIGN"].mean(), hitl.mean()])
        ambang.append(baris)
    k, a = np.mean(per_kelas, 0), np.mean(ambang, 0)
    return {
        "per_kelas": {c: {"tepat_kelas": round(float(k[i, 0]), 4), "terdeteksi_serangan": round(float(k[i, 1]), 4)}
                      for i, c in enumerate(CLASSES)},
        "ambang": [{"ambang_blokir": t, "benign_terblokir": round(float(a[i, 0]), 4),
                    "serangan_terblokir": round(float(a[i, 1]), 4), "porsi_hitl": round(float(a[i, 2]), 4)}
                   for i, t in enumerate(THRESHOLDS)],
    }


def soar_boundary_test():
    cases = [("172.20.9.1", 0.30), ("172.20.9.2", 0.45), ("172.20.9.3", 0.60),
             ("172.20.9.4", 0.77), ("172.20.9.5", 0.78), ("10.0.0.1", 1.00)]
    return [{"ip": ip, "skor": s, "aksi": p.execute_soar_playbook(ip, s, "BRUTE_FORCE", "UJI")["action"]}
            for ip, s in cases]


def uji_optimasi():
    """Membandingkan jumlah pohon dan kedalaman: F1 data bersih, F1 noise 0,5, dan latensi satu event."""
    def data(seed, n, level):
        random.seed(seed)
        rng = np.random.default_rng(seed)
        X = np.array([p._generate_synthetic_sample(c) for c in CLASSES for _ in range(n)], float)
        y = np.repeat(CLASSES, n)
        X = np.clip(X + rng.normal(0, level * X.std(0), X.shape), 0, None)
        X[:, [1, 2]] = np.rint(X[:, [1, 2]])
        return X, y

    def f1(model, X, y):
        a, d = y != "BENIGN", model.predict(X) != "BENIGN"
        tp, fp, fn = (a & d).sum(), (~a & d).sum(), (a & ~d).sum()
        return 2 * tp / (2 * tp + fp + fn), fp / (~a).sum()

    Xtr, ytr = data(42, 150, 0.0)
    sets = [(data(1000 + s, N, 0.0), data(1000 + s, N, 0.5)) for s in SEEDS]
    hasil = []
    for trees, depth in [(10, 8), (25, 8), (50, 8), (100, 4), (100, 8), (100, 12), (200, 8)]:
        m = RandomForestClassifier(n_estimators=trees, max_depth=depth, random_state=42).fit(Xtr, ytr)
        bersih = np.mean([f1(m, *b)[0] for b, _ in sets])
        noisy = np.mean([f1(m, *n) for _, n in sets], 0)
        waktu = []
        for x in sets[0][0][0][:200]:
            t = time.perf_counter()
            m.predict_proba(x.reshape(1, -1))
            waktu.append((time.perf_counter() - t) * 1000)
        hasil.append({"pohon": trees, "kedalaman": depth, "f1_bersih": round(float(bersih), 4),
                      "f1_noise_0_5": round(float(noisy[0]), 4), "fpr_noise_0_5": round(float(noisy[1]), 4),
                      "latensi_median_ms": round(float(np.median(waktu)), 3)})
    return hasil


def uji_skenario():
    """Rincian hasil Red Teaming per skenario (urutan event sama dengan endpoint red-team)."""
    p.reset_state()
    random.seed(123)
    hasil = {}
    for c in CLASSES:
        r = {"dikirim": 25, "ditolak": 0, "dinilai": 0, "terdeteksi": 0, "kelas_tepat": 0, "diblokir": 0}
        for _ in range(25):
            s = p._generate_synthetic_sample(c)
            ip = f"172.20.1.{random.randint(10, 60)}"
            res = p.analyze_event(p.TelemetryEvent(src_ip=ip, req_per_sec=s[0], failed_auth_count=s[1],
                                  unique_ports_scanned=s[2], avg_packet_size=s[3], payload_entropy=s[4]))
            if res.get("action") == "DROPPED_BY_BLOCKLIST":
                r["ditolak"] += 1
                continue
            r["dinilai"] += 1
            r["terdeteksi"] += res["prediction"] != "BENIGN"
            r["kelas_tepat"] += res["prediction"] == c
            r["diblokir"] += res["soar_action"]["action"] == "BLOCK_IP_FIREWALL"
        hasil[c] = {k: int(v) for k, v in r.items()}
    p.reset_state()
    return hasil


def uji_penyamaran(n=1000):
    """Penghindaran: fitur serangan digeser bertahap ke arah trafik normal (alfa 0 = asli)."""
    hasil = []
    for alfa in [0.0, 0.25, 0.5, 0.75]:
        per = {}
        for c in CLASSES[1:]:
            runs = []
            for seed in SEEDS:
                random.seed(2000 + seed)
                atk = np.array([p._generate_synthetic_sample(c) for _ in range(n)], float)
                ben = np.array([p._generate_synthetic_sample("BENIGN") for _ in range(n)], float)
                X = (1 - alfa) * atk + alfa * ben
                X[:, [1, 2]] = np.rint(X[:, [1, 2]])
                proba = p.AI_MODEL.predict_proba(X)
                classes = list(p.AI_MODEL.classes_)
                pred = p.AI_MODEL.classes_[proba.argmax(1)]
                score = 1 - proba[:, classes.index("BENIGN")]
                det = pred != "BENIGN"
                runs.append([det.mean(), (det & (score >= 0.78)).mean(),
                             (det & (score >= 0.45) & (score < 0.78)).mean()])
            m = np.mean(runs, 0)
            per[c] = {"terdeteksi": round(float(m[0]), 4), "diblokir": round(float(m[1]), 4),
                      "ke_analis": round(float(m[2]), 4)}
        hasil.append({"alfa": alfa, "hasil": per})
    return hasil


if __name__ == "__main__":
    hasil = {"uji_noise": noise_test(), "uji_batas_soar": soar_boundary_test(),
             "uji_noise_0_5": analisis_ambang_dan_kelas(0.5),
             "uji_optimasi": uji_optimasi(),
             "uji_skenario": uji_skenario(), "uji_penyamaran": uji_penyamaran()}
    print(json.dumps(hasil, indent=2))
    with open("hasil_evaluasi_tambahan.json", "w") as f:
        json.dump(hasil, f, indent=2)
