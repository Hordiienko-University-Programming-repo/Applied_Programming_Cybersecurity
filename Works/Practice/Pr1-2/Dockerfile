FROM python:3.11-slim
WORKDIR /app

COPY requirements.txt .

RUN python -m pip install --no-cache-dir --upgrade pip==26.2 setuptools==84.1.0
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY src ./src

ENV FLASK_APP=src/app.py
EXPOSE 5000

CMD ["/bin/sh", "-c", "python src/db.py && exec flask run --host=0.0.0.0 --port=5000"]
