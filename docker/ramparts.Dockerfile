# Built by `tooltrap scan`. By hand, from the project folder:
#   docker build -f docker/ramparts.Dockerfile -t tooltrap-ramparts .
# Linux only: the project's Windows builds have no detection rules.
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
COPY --from=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /usr/local/bin/uv

ADD --checksum=sha256:065d8943477a17b85583eaa8e069a771fc2f6c0b4c342b4dd3b17ad111b7dd58 --chmod=755 \
    https://github.com/highflame-ai/ramparts/releases/download/v0.9.2/ramparts-linux-x86_64 \
    /usr/local/bin/ramparts

# ToolTrap serves the tools to the scanner. It has its own environment, so its
# packages cannot change the scanner's.
WORKDIR /tooltrap
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --locked --no-dev

RUN useradd --create-home scanner
USER scanner
WORKDIR /home/scanner
RUN mkdir project
COPY docker/mcp.json project/mcp.json
