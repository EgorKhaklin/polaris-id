# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# Polaris Web App — Container image
#
# Lightweight production-ready image:
#   - Python 3.12 slim base
#   - Flask + psycopg2 + gunicorn
#   - Non-root user
#   - Healthcheck via the dashboard route
# ============================================================================

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Install psycopg2 build deps (libpq) and clean up
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpq5 \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# The runtime lock: every package pinned and hashed, compiled from requirements.in,
# so pip refuses any file whose hash the lock does not hold. Same file as Dockerfile.prod.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt

# Copy app code:
#   anchoring.py    R10-2 Merkle helper
#   zk.py           R10-1 ZK wrapper
#   webauthn_auth.py v8.97 WebAuthn/MFA module (app.py imports it at startup)
#   __version__.py  v9.06 canonical POLARIS_VERSION source (app.py imports it)
#   tracing.py      v9.187 opt-in OTel distributed tracing (P1.6)
#   sql_console.py  the /sql console, the first route module lifted out of
#                    app.py; app.py imports it at the END of startup
#   observability.py v9.31 operator-readable metrics (app.py + security.py
#                    import it at startup; v9.40 fix — was missed because
#                    the regression-guard regex didn't tolerate trailing
#                    comments on the `import observability  # ...` line)
COPY app.py security.py test_app.py gunicorn.conf.py ./
COPY anchoring.py zk.py webauthn_auth.py __version__.py observability.py pqc_signing.py custody.py rp_auth.py tracing.py mdoc.py vc.py sql_console.py verification_routes.py atlas_routes.py rp_api.py use_case_routes.py operator_routes.py federation_routes.py transparency_routes.py auth_routes.py status_routes.py credential_copy_keys.py wallet_copy.py  oid4vci_routes.py population.py lookup.py athena_board.py athena_selftest.py config_schema.py ./
COPY templates/ ./templates/
COPY static/   ./static/

# Run as non-root user
RUN useradd --uid 1000 --create-home polaris && chown -R polaris:polaris /app
USER polaris

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl --fail --silent http://localhost:5000/ || exit 1

# Default command runs gunicorn (production); override with `python3 app.py`
# for the Flask development server when debugging, with POLARIS_BIND_ADDRESS=0.0.0.0
# so that it answers the container's own network.
CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:app"]
