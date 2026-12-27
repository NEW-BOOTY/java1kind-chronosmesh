# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# ChronosMesh billing consumer — optional Kafka/Redpanda metering aggregator.
FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/billing-consumer .

FROM debian:bookworm-slim
RUN groupadd --system chronos && useradd --system --gid chronos --no-create-home chronos
COPY --from=build /out/billing-consumer /usr/local/bin/billing-consumer
USER chronos
ENTRYPOINT ["/usr/local/bin/billing-consumer"]
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
