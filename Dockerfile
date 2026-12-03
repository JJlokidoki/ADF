# syntax=docker/dockerfile:1
# Ферма в контейнере: сборка Go с CGO (нужен для SQLite) и рабочий образ
# с bash и python3 для скриптов эксплоитов.

FROM golang:1.25-bookworm AS build
WORKDIR /src

# Зависимости кэшируются отдельным слоем, пока не меняются go.mod и go.sum
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/farm .

# Debian той же версии, что и в сборке: бинарь динамически связан с glibc.
# Образ python уже содержит bash и python3.
FROM python:3.13-slim-bookworm

COPY --from=build /out/farm /usr/local/bin/farm

# Ферма работает не от root; конфиг, база, скрипты и секрет лежат в /home/farm/.farm.
# Каталог создаётся здесь, чтобы том получил правильного владельца
RUN useradd --create-home --shell /bin/bash farm \
    && mkdir /home/farm/.farm \
    && chown farm:farm /home/farm/.farm
ENV HOME=/home/farm
USER farm

VOLUME /home/farm/.farm
EXPOSE 8081

# /healthz отвечает без секрета
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -c "import sys, urllib.request; sys.exit(0 if b'ok' in urllib.request.urlopen('http://127.0.0.1:8081/healthz', timeout=2).read() else 1)"

# Команду можно переопределить: docker run ... farm server --listen 0.0.0.0:9000
ENTRYPOINT ["farm"]
CMD ["server"]
