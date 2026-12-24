# syntax=docker/dockerfile:1

############################
# Build stage
############################
FROM rust:1.99-slim-trixie AS builder
WORKDIR /app

# Never let sqlx macros try to reach a live database during the image build.
ENV SQLX_OFFLINE=true

COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY migrations ./migrations

# Cache mounts keep the crate registry and compiled deps between builds,
# so only your own code recompiles. The binary is copied out of the
# cached target dir because cache mounts are not part of the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked \
 && cp target/release/db_backup_service /usr/local/bin/db_backup_service

############################
# Runtime stage
############################
FROM debian:trixie-slim AS runtime

# Newest major version of pg_dump from the PostgreSQL apt repository: pg_dump
# can back up servers of its own version and older, never newer.
ARG PG_CLIENT_VERSION=18
# MongoDB Database Tools (mongodump) aren't packaged by Debian.
# Versions: https://www.mongodb.com/try/download/database-tools
ARG MONGO_TOOLS_VERSION=100.20.1
ARG TARGETARCH

# ca-certificates: for TLS to the databases being backed up.
# mariadb-client: mariadb-dump, which also backs up MySQL servers.
# sqlite3: handy for inspecting the DB inside the container (optional).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl postgresql-common \
 && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y \
 && apt-get install -y --no-install-recommends \
        "postgresql-client-${PG_CLIENT_VERSION}" mariadb-client sqlite3 \
 && case "${TARGETARCH:-amd64}" in \
        amd64) mongo_platform=debian13-x86_64 ;; \
        arm64) mongo_platform=ubuntu2404-arm64 ;; \
        *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && curl -fsSL -o /tmp/mongodb-tools.deb \
        "https://fastdl.mongodb.org/tools/db/mongodb-database-tools-${mongo_platform}-${MONGO_TOOLS_VERSION}.deb" \
 && apt-get install -y --no-install-recommends /tmp/mongodb-tools.deb \
 && rm /tmp/mongodb-tools.deb \
 && apt-get purge -y --auto-remove curl \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin app \
 && mkdir -p /app/data /app/backups \
 && chown -R app:app /app \
 && chmod 700 /app/backups

WORKDIR /app
COPY --from=builder /usr/local/bin/db_backup_service /usr/local/bin/db_backup_service

USER app

EXPOSE 8080

# Absolute path (three slashes) so it doesn't depend on the working directory.
ENV DATABASE_URL=sqlite:///app/data/app.db

ENV BACKUP_DIR=/app/backups

# The SQLite file and the encrypted backups live here; mount volumes so they
# survive container rebuilds. Keep backups on different storage from the
# databases they protect.
VOLUME ["/app/data", "/app/backups"]

CMD ["db_backup_service"]
