FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 gateway && mkdir -p /app/data /app/.local && chown -R gateway:gateway /app/data /app/.local
COPY gateway ./gateway
USER gateway
EXPOSE 8000
CMD ["python","-m","uvicorn","gateway.app:create_app","--factory","--host","0.0.0.0","--port","8000","--no-proxy-headers"]
