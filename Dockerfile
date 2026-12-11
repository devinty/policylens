FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=10000

WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt 'gunicorn>=23,<27' \
    && groupadd --gid 10001 policylens \
    && useradd --uid 10001 --gid 10001 --create-home policylens
COPY app/ ./app/
COPY tests/fixtures/demo/ ./tests/fixtures/demo/

USER policylens
EXPOSE 10000
CMD ["sh", "-c", "exec gunicorn --bind \"0.0.0.0:${PORT}\" --workers 2 --threads 2 'app:create_app()'"]
