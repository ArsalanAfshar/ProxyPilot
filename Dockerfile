#############################################
# MTProto Proxy (official source) + tiny admin dashboard
#
# Stage 1 builds the exact same binary used by the official
# `telegrammessenger/proxy` Railway template
# (https://github.com/TelegramMessenger/MTProxy), so proxy
# behaviour/performance is unchanged.
#
# Stage 2 is a minimal runtime image containing:
#   - the compiled mtproto-proxy binary (TCP 443, unchanged)
#   - python3 (stdlib only) running the admin dashboard on
#     Railway's HTTP $PORT
#   - a shell entrypoint that supervises both processes
#
# NOTE: no VOLUME instruction here on purpose — Railway rejects
# Dockerfile VOLUME directives. Persistent storage is handled by
# mounting a Railway Volume at /data from the Railway dashboard
# (see README.md). The app also works without a volume attached,
# it just won't persist data across redeploys in that case.
#############################################

FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates build-essential libssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN git clone --depth 1 https://github.com/TelegramMessenger/MTProxy.git . \
    && make -j"$(nproc)"

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl python3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/objs/bin/mtproto-proxy /usr/local/bin/mtproto-proxy
COPY entrypoint.sh /entrypoint.sh
COPY dashboard.py /app/dashboard.py
RUN chmod +x /entrypoint.sh

ENV WORKERS=4
# MTProto proxy TCP port (expose via Railway TCP Proxy -> internal port 443)
EXPOSE 443
# Admin dashboard HTTP port (Railway sets $PORT automatically)
EXPOSE 8080

ENTRYPOINT ["/entrypoint.sh"]
