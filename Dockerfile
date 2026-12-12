FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir ".[checkers,audit]" \
    && useradd --create-home codeproof \
    && chown -R codeproof:codeproof /app
USER codeproof
ENTRYPOINT ["codeproof"]
