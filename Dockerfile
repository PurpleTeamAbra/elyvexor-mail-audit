FROM python:3.12-slim

WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY email_validator.py opt_in.py app.py disposable-domains-example.txt ./
RUN mv disposable-domains-example.txt disposable-domains.txt
RUN addgroup --system elyvexor && adduser --system --ingroup elyvexor elyvexor \
    && mkdir -p /app/data && chown -R elyvexor:elyvexor /app
USER elyvexor

EXPOSE 5001
ENV RATE_LIMIT_DB=/tmp/rate-limit.sqlite3
CMD ["gunicorn", "--bind", "0.0.0.0:5001", "--workers", "2", "--timeout", "120", "app:app"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/api/health', timeout=3)" || exit 1
