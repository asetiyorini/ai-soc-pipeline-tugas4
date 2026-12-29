# AI-SOC Pipeline v2.4.0 (Tugas 4 PJ065 Cyber Security)

S2 Informatika PJJ, Universitas Amikom Yogyakarta. Dosen: Melwin Syafrizal, S.Kom., M.Eng., Ph.D.

Anggota: Jois Taludio (25.55.1821), Asih Setiyorini (25.55.1792)

Prototipe deteksi dan pencegahan intrusi 5 lapisan. Untuk lab tertutup, bukan produksi.

## Menjalankan
    pip install -r requirements.txt
    uvicorn ai_soc_pipeline_final:app --port 8001

- Dasbor SIEM: http://localhost:8001/dashboard
- Swagger UI: http://localhost:8001/docs

## Simulasi serangan (terminal kedua)
    python simulasi_serangan.py
    python simulasi_serangan.py --berhenti-di-hitl   # keputusan analis lewat dasbor

Sebelum mengulang simulasi, matikan server dan hapus ai_soc_pipeline.db.

## Wazuh (Layer 4, butuh Docker)
    bash wazuh/jalankan_wazuh.sh   # sekali, tunggu sampai selesai
    python simulasi_serangan.py    # server AI-SOC harus sudah jalan
    bash wazuh/lihat_alert.sh      # alert, level, dan teknik MITRE dari Wazuh

Hanya manager, tanpa indexer dan dashboard. Matikan dengan `docker rm -f wazuh`.

## Evaluasi dataset CIC-IDS2017 (eksperimen terpisah)
Unduh MachineLearningCSV.zip dari https://www.unb.ca/cic/datasets/ids-2017.html, ekstrak CSV Selasa dan
Jumat PortScan ke `data/cicids2017/` (jangan di-commit).

    pip install -r requirements-eksperimen.txt
    python evaluasi_cicids2017.py data/cicids2017

## Explainable AI (SHAP)
Setiap alert berisi `xai_top_features` dengan `shap_value` (kontribusi fitur ke threat score) dan `shap_base_value`.
Jumlah nilai dasar dan seluruh kontribusi sama dengan `threat_score`. Pasang dulu: `pip install -r requirements.txt`.

## Kolektor log (Layer 1 dan 2)
    python kolektor_log.py     # terminal 2: memantau logs/traffic.log
    python pemutar_log.py      # terminal 3: memutar data/contoh_lalu_lintas.log

Hapus ai_soc_pipeline.db (server mati) sebelum mengulang.

## Mode iptables (Layer 5), jalankan di Docker
    docker build -t ai-soc .
    docker run --rm --name soc --cap-add=NET_ADMIN -e FIREWALL_MODE=iptables -p 8001:8001 ai-soc
    docker exec -it soc python kolektor_log.py   # terminal 2
    docker exec -it soc python pemutar_log.py    # terminal 3
    docker exec soc iptables -S INPUT            # lihat aturan

Bawaan FIREWALL_MODE=simulasi: aturan hanya dicatat. Aturan dibatasi untuk 172.20.0.0/16.

## Evaluasi
    POST /api/v1/evaluate/red-team?samples_per_class=25   # mengosongkan data uji sebelumnya
    python evaluasi_tambahan.py                           # uji gangguan, ambang, parameter

## Keterbatasan
Data sintetis, iptables baru diuji di lab terisolasi, belum ada autentikasi.

## Video demo
Tautan: https://www.youtube.com/watch?v=hGb-OFUA9fA

Isi video: arsitektur, repositori, penerapan Layer 1 sampai 5, red teaming 100 event, dan uji iptables.
Layar disusun dari tangkapan otomatis dan keluaran asli di server uji (tanpa rekaman layar langsung).
Uji iptables pada video dijalankan di Linux network namespace. Angka MTTD dan MTTR berbeda dari paper,
yang memakai hasil GitHub Codespaces.
