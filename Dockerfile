FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends iptables && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ai_soc_pipeline_final.py kolektor_log.py pemutar_log.py simulasi_serangan.py ./
COPY data ./data
EXPOSE 8001
CMD ["uvicorn", "ai_soc_pipeline_final:app", "--host", "0.0.0.0", "--port", "8001"]
