FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Apply Bookworm security updates for libraries present in the reviewed base.
RUN apt-get -o Acquire::Retries=2 update \
    && apt-get install -y --no-install-recommends --only-upgrade \
        libpam0g libpam-modules libpam-modules-bin libpam-runtime libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/vscan
COPY requirements.txt .
RUN --mount=type=secret,id=proxy_ca \
    if [ -r /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi; \
    pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 vscan \
    && useradd --uid 10001 --gid 10001 --no-create-home vscan \
    && install -d -o vscan -g vscan /data
COPY --chown=10001:10001 app app
USER vscan
EXPOSE 8000
ENV DATABASE_URL=sqlite:////data/vscan.db VSCAN_PRODUCTION=1
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s \
    CMD ["python", "-c", "from urllib.request import ProxyHandler, build_opener; build_opener(ProxyHandler({})).open('http://127.0.0.1:8000/health', timeout=3).close()"]
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
