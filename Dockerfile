FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY email_validator.py opt_in.py app.py ./

EXPOSE 5001
ENV RATE_LIMIT_DB=/tmp/rate-limit.sqlite3
CMD ["gunicorn", "--bind", "0.0.0.0:5001", "--workers", "2", "--timeout", "120", "app:app"]
