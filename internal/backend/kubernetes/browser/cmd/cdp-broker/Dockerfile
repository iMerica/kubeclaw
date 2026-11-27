FROM golang:1.26.1 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal ./internal
COPY api ./api
RUN CGO_ENABLED=0 go build -trimpath -o /out/kubeclaw-cdp-broker ./internal/backend/kubernetes/browser/cmd/cdp-broker

FROM scratch
COPY --from=build /out/kubeclaw-cdp-broker /kubeclaw-cdp-broker
USER 1000:1000
EXPOSE 9443/tcp
ENTRYPOINT ["/kubeclaw-cdp-broker"]
