FROM python:3.12-alpine
RUN pip install --no-cache-dir segno==1.6.1
WORKDIR /app
COPY app.py index.html ./
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=60s --timeout=5s CMD wget -qO- http://127.0.0.1:21180/healthz || exit 1
CMD ["python", "/app/app.py"]
