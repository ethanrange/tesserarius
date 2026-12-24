FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags="-s -X github.com/ethanrange/tesserarius/internal/shell.version=$VERSION" -o /tesserarius ./cmd/tesserarius
# Create empty volume mount points owned by 65534 (Distroless has no shell)
RUN mkdir -p /dirs/state /dirs/out

FROM gcr.io/distroless/static-debian13@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
LABEL org.opencontainers.image.source=https://github.com/ethanrange/tesserarius
COPY --from=build /tesserarius /tesserarius
COPY --from=build --chown=65534:65534 --chmod=700 /dirs/state /state
COPY --from=build --chown=65534:65534 /dirs/out /out
USER 65534:65534
ENTRYPOINT ["/tesserarius"]
