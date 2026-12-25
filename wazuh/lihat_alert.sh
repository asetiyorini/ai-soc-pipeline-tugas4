#!/usr/bin/env bash
# Menampilkan 10 alert AI-SOC terakhir yang sudah diproses Wazuh.
docker exec wazuh grep '"integration":"ai-soc"' /var/ossec/logs/alerts/alerts.json | tail -10 |
python3 -c 'import sys,json
for l in sys.stdin:
    a=json.loads(l); r=a["rule"]
    print(r["id"], "level", r["level"], "|", r["description"], "|", r.get("mitre",{}).get("id","-"))'
