FROM golang:1.24-alpine AS builder
WORKDIR /app
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /nexcore-secscan ./cmd/nexcore-secscan

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /nexcore-secscan /usr/local/bin/nexcore-secscan
COPY demo-target ./demo-target
EXPOSE 8080
ENTRYPOINT ["nexcore-secscan", "serve", "--addr", ":8080"]
