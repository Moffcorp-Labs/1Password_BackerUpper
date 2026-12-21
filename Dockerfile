# Base images are pinned by digest. Update the tag comment and the digest together.

# golang:1.25
FROM golang@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /backerupper . && mkdir /backup

# 1password/op:2 (op CLI 2.44.0), the official image
FROM 1password/op@sha256:c10e5bcacebcfe076103a1346db6844b40951ddefb6c9c74b0f54ef7c0892a53 AS op

# gcr.io/distroless/static-debian12:nonroot: no shell, no package manager, CA certificates only
FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=op /usr/local/bin/op /usr/local/bin/op
COPY --from=build /backerupper /backerupper
# Owned by the nonroot user, so a new named volume on /backup is writable with no setup.
COPY --from=build --chown=65532:65532 /backup /backup
# op keeps its state under HOME. /tmp is a tmpfs when the root filesystem is read-only.
ENV HOME=/tmp
USER nonroot
ENTRYPOINT ["/backerupper"]
