ARG PYTHON_VERSION=3.13
ARG ALPINE_VERSION=3.23
ARG PYTHON_ABI=cp313-cp313
ARG MUSLLINUX_ARCH=aarch64
ARG MUSLLINUX_VERSION=2026.11.27-1

FROM quay.io/pypa/musllinux_1_2_${MUSLLINUX_ARCH}:${MUSLLINUX_VERSION} AS wheel-build

ARG PYTHON_ABI

WORKDIR /build

COPY requirements.txt ./
RUN /opt/python/${PYTHON_ABI}/bin/pip wheel \
--require-hashes \
--wheel-dir /wheels \
-r requirements.txt

FROM python:${PYTHON_VERSION}-alpine${ALPINE_VERSION} AS python-build

ENV PYTHONDONTWRITEBYTECODE=1 \
PYTHONUNBUFFERED=1 \
PIP_NO_CACHE_DIR=1 \
VIRTUAL_ENV="/opt/venv" \
PATH="/opt/venv/bin:$PATH"

WORKDIR /build

COPY requirements.txt ./
COPY --from=wheel-build /wheels /wheels
RUN python -m venv "$VIRTUAL_ENV" && \
pip install --no-index /wheels/*.whl && \
pip uninstall --yes pip setuptools

FROM python:${PYTHON_VERSION}-alpine${ALPINE_VERSION}

ENV PYTHONDONTWRITEBYTECODE=1 \
PYTHONUNBUFFERED=1 \
PORT=8080 \
VIRTUAL_ENV="/opt/venv" \
PATH="/opt/venv/bin:$PATH"

RUN python -m pip uninstall --yes pip setuptools && \
addgroup -S -g 65532 nonroot && \
adduser -S -D -H -u 65532 -G nonroot nonroot

WORKDIR /app

COPY --from=python-build --chown=65532:65532 /opt/venv /opt/venv
COPY --chown=65532:65532 ["app.py", "generate_reports.py", "guardrail_manifest.json", "./"]

EXPOSE 8080

USER 65532:65532

ENTRYPOINT ["/opt/venv/bin/python", "app.py"]
