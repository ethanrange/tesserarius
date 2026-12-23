FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /tesserarius ./cmd/tesserarius
# Empty volume mount points, so a new named volume starts owned by 65534. Distroless has no shell.
RUN mkdir -p /dirs/state /dirs/out && chmod 0700 /dirs/state && chmod 0755 /dirs/out

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /tesserarius /tesserarius
COPY --from=build --chown=65534:65534 --chmod=700 /dirs/state /state
COPY --from=build --chown=65534:65534 /dirs/out /out
USER 65534:65534
ENTRYPOINT ["/tesserarius"]
