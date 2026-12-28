# Runs Ramparts against a ToolTrap sample. Build from the project folder:
#   docker build -f docker/ramparts.Dockerfile -t tooltrap-ramparts .
# The dataset is mounted when a scan runs, at /tooltrap/dataset.
# Linux only: the project's Windows builds have no detection rules.
FROM python:3.11-slim

ADD --checksum=sha256:065d8943477a17b85583eaa8e069a771fc2f6c0b4c342b4dd3b17ad111b7dd58 --chmod=755 \
    https://github.com/highflame-ai/ramparts/releases/download/v0.9.2/ramparts-linux-x86_64 \
    /usr/local/bin/ramparts

COPY --from=ghcr.io/astral-sh/uv:0.14 /uv /usr/local/bin/uv

WORKDIR /tooltrap
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --locked --no-dev && rm /usr/local/bin/uv

# A scan needs no network and no rights outside its own home folder.
RUN useradd --create-home scanner
USER scanner
WORKDIR /home/scanner
