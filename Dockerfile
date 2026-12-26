FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_HOST=0.0.0.0 \
    LAB_PORT=8080 \
    LAB_DB_PATH=/app/data/store.db

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY run.py ./run.py
COPY scripts ./scripts

RUN mkdir -p /app/data /app/uploads /app/sample_files \
    && useradd --create-home --shell /bin/bash labuser \
    && chown -R labuser:labuser /app

USER labuser

EXPOSE 8080

CMD ["python", "run.py"]
