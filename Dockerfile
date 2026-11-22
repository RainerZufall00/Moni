# Trivy-Client für Image-Scans (die Datenbank hält der separate Trivy-Server)
FROM aquasec/trivy:0.68.2 AS trivy

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MONI_DATABASE_URL=sqlite:////data/moni.db \
    # Nur diesem Proxy X-Forwarded-* glauben (bei Bedarf in .env überschreiben)
    FORWARDED_ALLOW_IPS=127.0.0.1

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

WORKDIR /srv
COPY pyproject.toml ./
COPY app ./app
RUN pip install . \
 && useradd --system --uid 10001 --user-group --no-create-home moni \
 && mkdir -p /data && chown moni:moni /data
COPY docker/entrypoint.sh /usr/local/bin/moni-entrypoint

# Startet als root, übernimmt /data und wechselt dann zu UID 10001 (siehe Entrypoint)
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

ENTRYPOINT ["/usr/local/bin/moni-entrypoint"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
