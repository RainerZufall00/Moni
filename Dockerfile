# Alle Basis-Images sind per Digest festgelegt: Ein Build bekommt genau diese Images, auch wenn
# jemand den Tag in der Registry umbiegt. Neue Versionen kommen als Pull-Request von Dependabot
# (.github/dependabot.yml) und laufen vor dem Merge durch die CI.

# Trivy für den Scanner-Container (python -m app.scanner), aus dem Quelltext gebaut: Das offizielle
# Image hinkt bei Go- und Bibliotheks-Fixes oft hinterher. Fester Commit des Release-Tags; Module
# werden über go.sum geprüft. Neue Trivy-Version: TRIVY_VERSION und TRIVY_COMMIT von Hand anheben,
# die Zeile mit `go get` anpassen oder streichen, sobald das Release die Fixes selbst mitbringt.
# Der Tag wird mitgeholt, damit Go die Version (v0.77.0+dirty) in die Build-Info schreibt – ohne ihn
# steht dort eine Pseudo-Version v0.0.0-…, und Trivy meldet sich selbst mit alten Trivy-CVEs.
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS trivy
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_COMMIT=4443afacf0ed5869ea54462418ba06d9aaecdc0d
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod \
    git init -q . \
 && git fetch -q --depth 1 https://github.com/aquasecurity/trivy "refs/tags/v${TRIVY_VERSION}:refs/tags/v${TRIVY_VERSION}" \
 && test "$(git rev-parse "v${TRIVY_VERSION}^{commit}")" = "$TRIVY_COMMIT" \
 && git checkout -q "$TRIVY_COMMIT" \
 && go get golang.org/x/net@v0.64.0 \
 && go build -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" \
      -o /usr/local/bin/trivy ./cmd/trivy
# uv nur beim Bauen, um uv.lock auszulesen – landet nicht im fertigen Image
FROM ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c AS uv

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/srv \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MONI_DATABASE_URL=sqlite:////data/moni.db \
    # Nur diesem Proxy X-Forwarded-* glauben (bei Bedarf in .env überschreiben)
    FORWARDED_ALLOW_IPS=127.0.0.1

# Sicherheitsupdates des Basis-Images einspielen (das Image wird wöchentlich neu gebaut;
# Debian-Pakete sind vom Paketsystem signiert)
RUN apt-get update \
 && apt-get -y upgrade \
 && rm -rf /var/lib/apt/lists/*

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

WORKDIR /srv
COPY pyproject.toml uv.lock ./
# Python-Abhängigkeiten: genau die Versionen aus uv.lock, jede Datei gegen ihre SHA-256-Prüfsumme
# geprüft (--require-hashes, --no-deps: nichts wird nachgeladen). Moni selbst wird nicht als Paket
# gebaut (das bräuchte ein ungeprüftes setuptools), sondern läuft direkt aus /srv.
# pip wird danach entfernt – zur Laufzeit nicht gebraucht, bringt eigene Bibliotheken mit.
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /tmp/requirements.txt \
 && pip install --require-hashes --no-deps -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && pip uninstall -y pip setuptools wheel \
 && rm -rf /usr/local/lib/python3.13/ensurepip /root/.cache \
 && useradd --system --uid 10001 --user-group --no-create-home moni \
 && mkdir -p /data && chown moni:moni /data
COPY app ./app
COPY docker/entrypoint.sh /usr/local/bin/moni-entrypoint

# Startet als root, übernimmt /data und wechselt dann zu UID 10001 (siehe Entrypoint)
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

ENTRYPOINT ["/usr/local/bin/moni-entrypoint"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
