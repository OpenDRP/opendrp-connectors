FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ENV PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-compile --no-cache-dir --require-hashes -r /tmp/requirements.txt
RUN --network=none --mount=type=bind,source=opendrp_connector_sdk-0.12.0-py3-none-any.whl,target=/tmp/opendrp_connector_sdk-0.12.0-py3-none-any.whl \
    pip install --no-compile --no-cache-dir --no-index --no-deps /tmp/opendrp_connector_sdk-0.12.0-py3-none-any.whl && pip check
COPY LICENSE NOTICE connector.yaml main.py /app/
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CONNECTOR_LIVENESS_FILE=/tmp/opendrp-connector-alive
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD python -c "import os,time;assert time.time()-os.stat(os.environ['CONNECTOR_LIVENESS_FILE']).st_mtime < 90"
CMD ["python", "main.py"]
