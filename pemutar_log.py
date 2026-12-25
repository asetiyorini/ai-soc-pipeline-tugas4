"""Memutar ulang file log ke logs/traffic.log dengan cap waktu baru (simulasi lalu lintas masuk)."""
import sys
import time
from pathlib import Path

sumber = Path(sys.argv[1] if len(sys.argv) > 1 else "data/contoh_lalu_lintas.log")
tujuan = Path("logs/traffic.log")
tujuan.parent.mkdir(exist_ok=True)
for baris in sumber.read_text().splitlines():
    if not baris or baris.startswith("#"):
        continue
    with tujuan.open("a") as f:
        f.write(f"ts={time.time():.3f} {baris}\n")
    print("ditulis:", baris)
    time.sleep(1)
