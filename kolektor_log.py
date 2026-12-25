"""Layer 1-2: memantau file log (seperti Filebeat) dan mengirim tiap baris baru ke pipeline.

Jalankan server dulu, lalu:  python kolektor_log.py
MTTD ujung ke ujung dihitung dari waktu baris ditulis (ts=) sampai alert diterima.
"""
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

LOG = Path("logs/traffic.log")
URL = "http://127.0.0.1:8001/api/v1/pipeline/ingest-raw"
JEDA = 0.2  # detik antar pengecekan file


def kirim(baris: str) -> None:
    bagian = baris.split()
    ts = next((float(b[3:]) for b in bagian if b.startswith("ts=")), None)
    line = " ".join(b for b in bagian if not b.startswith("ts="))
    req = urllib.request.Request(URL, data=json.dumps({"line": line}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            out = json.load(res)
    except urllib.error.HTTPError as e:
        print(f"[DITOLAK {e.code}] format baris tidak valid")
        return
    except urllib.error.URLError:
        print("[GAGAL] server belum menyala di port 8001")
        return
    h = out["result"]
    total = f" | ujung ke ujung {(time.time() - ts) * 1000:.0f} ms" if ts else ""
    if "prediction" in h:
        print(f"{h['src_ip_masked']:17} {h['prediction']:18} skor {h['threat_score']:<5} "
              f"{h['soar_action']['action']}{total}")
    else:
        print(f"{h['src_ip_masked']:17} {h['action']}{total}")


def pantau() -> None:
    LOG.parent.mkdir(exist_ok=True)
    LOG.touch()
    print(f"Memantau {LOG}. Tekan Ctrl+C untuk berhenti.")
    with LOG.open() as f:
        f.seek(0, 2)  # hanya baris baru
        sisa = ""
        while True:
            potongan = f.readline()
            if not potongan:
                time.sleep(JEDA)
                continue
            sisa += potongan
            if not sisa.endswith("\n"):
                continue  # baris belum selesai ditulis
            baris, sisa = sisa.strip(), ""
            if baris and not baris.startswith("#"):
                kirim(baris)


if __name__ == "__main__":
    try:
        pantau()
    except KeyboardInterrupt:
        pass
