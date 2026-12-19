FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
RUN useradd -m -u 10001 vhack && chown -R vhack:vhack /app
USER vhack
EXPOSE 8208
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8208/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8208"]
