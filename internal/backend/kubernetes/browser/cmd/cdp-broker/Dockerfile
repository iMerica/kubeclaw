# REQUIRED PIN (C-10): GO_IMAGE must be a digest-pinned Go toolchain image, e.g.
#   docker build --build-arg GO_IMAGE=golang:1.26.1@sha256:<verified digest> ...
# There is deliberately no default; an unset or unpinned value fails the build.
ARG GO_IMAGE
FROM ${GO_IMAGE} AS build
ARG GO_IMAGE
RUN case "${GO_IMAGE}" in *@sha256:????????????????????????????????????????????????????????????????) ;; *) echo "GO_IMAGE must be pinned by sha256 digest" >&2; exit 1 ;; esac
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
