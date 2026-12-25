"""Simulasi serangan terhadap AI-SOC Pipeline (hanya untuk lab sendiri)."""
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8001"


def panggil(path, data=None, method="POST"):
    req = urllib.request.Request(
        BASE + path, method=method,
        data=json.dumps(data).encode() if data else None,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as res:
        return json.load(res)


def kirim(judul, ip, rps, gagal, port, ukuran, entropi):
    line = (f"src={ip} dst=10.0.0.10 rps={rps} failed={gagal} ports={port} "
            f"size={ukuran} entropy={entropi}")
    out = panggil("/api/v1/pipeline/ingest-raw", {"line": line})
    hasil = out["result"]
    print(f"\n=== {judul} ===")
    print("LOG MENTAH :", out["raw_log"])
    print("HASIL PARSE:", json.dumps(out["parsed_event"]))
    if "prediction" in hasil:
        print("PREDIKSI   :", hasil["prediction"], "| skor", hasil["threat_score"])
        print("MITRE      :", hasil["mitre_attack"]["technique_id"])
        print("AKSI SOAR  :", hasil["soar_action"]["action"])
    else:
        print("AKSI       :", hasil["action"])
    return hasil


kirim("1. NORMAL", "192.168.50.10", 5.0, 0, 2, 600.0, 3.5)
for n in (1, 2, 3):
    kirim(f"2. PORT SCAN (kiriman {n})", "172.20.5.11", 70, 1, 50, 70, 2.0)
brute = kirim("3. BRUTE FORCE", "172.20.5.12", 45, 25, 1, 280, 5.6)
kirim("4. SLOW RATE (evasion)", "172.20.5.13", 5, 5, 8, 200, 5.0)
ragu = kirim("5. KASUS RAGU (masuk analis)", "172.20.5.20", 7.4, 2, 7, 151.8, 5.1)
kirim("6. WHITELIST", "10.0.0.1", 70, 1, 50, 70, 2.0)

if "alert_id" not in brute or "alert_id" not in ragu:
    print("\nIP uji sudah diblokir dari pengujian sebelumnya. Matikan server, "
          "hapus ai_soc_pipeline.db, nyalakan lagi, lalu ulangi.")
elif "--berhenti-di-hitl" not in __import__("sys").argv:
    print("\n=== 7. KEPUTUSAN ANALIS ===")
    print(panggil("/api/v1/soar/hitl/resolve", {
        "alert_id": ragu["alert_id"], "decision": "BLOCK", "analyst_name": "SOC-Analyst-01"}))
    print("\n=== 8. ROLLBACK ===")
    print(panggil("/api/v1/soar/unblock", {
        "alert_id": brute["alert_id"], "analyst_name": "SOC-Analyst-01"}))
