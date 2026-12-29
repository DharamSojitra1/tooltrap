# Built by `tooltrap scan`. By hand, from the project folder:
#   docker build -f docker/cisco.Dockerfile -t tooltrap-cisco .
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
COPY --from=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /usr/local/bin/uv

# The date fixes the versions of the packages that the scanner depends on.
RUN UV_TOOL_DIR=/opt/tools UV_TOOL_BIN_DIR=/usr/local/bin \
    uv tool install --exclude-newer 2026-12-28T12:00:00Z "cisco-ai-mcp-scanner==4.8.9"

# ToolTrap serves the tools to the scanner. It has its own environment, so its
# packages cannot change the scanner's.
WORKDIR /tooltrap
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --locked --no-dev

RUN useradd --create-home scanner
USER scanner
# Without this it first tries to download a price list, which needs a network.
ENV LITELLM_LOCAL_MODEL_COST_MAP=True
WORKDIR /home/scanner
RUN mkdir project
COPY docker/mcp.json project/.mcp.json
