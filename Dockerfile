FROM golang:1.27.4-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -tags "$(cat build-tags.txt)" -o /out/tailcat ./cmd/tailcat

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tailcat /usr/local/bin/tailcat
ENTRYPOINT ["/usr/local/bin/tailcat"]
