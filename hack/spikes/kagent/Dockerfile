# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY adapter.go main.go ./
RUN CGO_ENABLED=0 go build -o /out/openclaw-kagent-byo .

FROM ghcr.io/openclaw/openclaw@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1
COPY --from=build /out/openclaw-kagent-byo /usr/local/bin/openclaw-kagent-byo
ENTRYPOINT ["/usr/local/bin/openclaw-kagent-byo"]
