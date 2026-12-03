FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 MES_DATA_DIR=/data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY mes_aps.py .
COPY templates/ templates/
COPY static/ static/
RUN useradd -m mes && mkdir -p /data && chown mes /data
USER mes
VOLUME /data
EXPOSE 8000
# 1 processo com várias threads: SQLite agradece; o bloqueio de login fica no banco.
CMD ["gunicorn", "-w", "1", "--threads", "8", "-b", "0.0.0.0:8000", "--access-logfile", "-", "mes_aps:app"]
