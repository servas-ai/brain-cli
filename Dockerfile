# syntax=docker/dockerfile:1
# brain-adapter (SyncLogin adapter in front of the Brain Forge) + brain-github-app (GitHub App token refresher).
# One image, two commands: /brain-adapter (default) and /brain-github-app (sidecar/init).
FROM golang:1.27-bookworm AS build
ARG VERSION=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/brain-adapter ./cmd/brain-adapter \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/brain-github-app ./cmd/brain-github-app

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$REVISION \
      org.opencontainers.image.source="https://github.com/servas-ai/brain-cli"
COPY --from=build /out/brain-adapter /brain-adapter
COPY --from=build /out/brain-github-app /brain-github-app
USER nonroot:nonroot
EXPOSE 8088
ENTRYPOINT ["/brain-adapter"]
