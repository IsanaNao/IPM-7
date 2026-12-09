# Syft erzeugt die SBOM beobachteter Container-Images. Fuer reproduzierbare Builds eine feste Version setzen:
#   docker compose build --build-arg SYFT_IMAGE=anchore/syft:vX.Y.Z m3
ARG SYFT_IMAGE=anchore/syft:latest
FROM ${SYFT_IMAGE} AS syft

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=syft /syft /usr/local/bin/syft

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
