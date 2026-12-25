#!/usr/bin/env bash
# Menjalankan Wazuh manager (tanpa indexer/dashboard) dan membaca alert AI-SOC.
# Pakai dari folder repo:  bash wazuh/jalankan_wazuh.sh
set -e
mkdir -p logs
touch logs/alerts_wazuh.json
docker rm -f wazuh >/dev/null 2>&1 || true
docker run -d --name wazuh \
  -v "$PWD/wazuh/local_rules.xml:/wazuh-config-mount/etc/rules/local_rules.xml" \
  -v "$PWD/logs:/aisoc-logs:ro" \
  wazuh/wazuh-manager:4.14.11
echo "Menunggu Wazuh siap..."
sleep 60
docker exec wazuh bash -c 'cat >> /var/ossec/etc/ossec.conf <<XML
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/aisoc-logs/alerts_wazuh.json</location>
  </localfile>
</ossec_config>
XML'
docker exec wazuh /var/ossec/bin/wazuh-control restart
echo "Selesai. Sekarang jalankan simulasi, lalu: bash wazuh/lihat_alert.sh"
