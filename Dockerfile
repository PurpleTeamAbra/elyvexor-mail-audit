FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY email_validator.py opt_in.py app.py ./

EXPOSE 5000
CMD ["python", "app.py"]
