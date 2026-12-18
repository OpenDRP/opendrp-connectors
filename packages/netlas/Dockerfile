FROM python:3.12-slim
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt
COPY opendrp_connector_sdk-*.whl /tmp/
RUN pip install --no-index --no-deps /tmp/*.whl && pip check && rm /tmp/*.whl
COPY LICENSE NOTICE connector.yaml main.py /app/
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CONNECTOR_LIVENESS_FILE=/tmp/opendrp-connector-alive
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD python -c "import os,time;assert time.time()-os.stat(os.environ['CONNECTOR_LIVENESS_FILE']).st_mtime < 90"
CMD ["python", "main.py"]
