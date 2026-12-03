# external-provisioner with the patch blockstor-csi needs for tenant-key
# volumes whose claim CDI or Velero creates in another namespace than the
# one that ends up with the volume: the driver resolves that namespace and
# the PV's Secret references follow it.
# See patches/ and ../docs/tenant-key-encryption.md.
FROM --platform=$BUILDPLATFORM golang:1.26 AS builder

ARG UPSTREAM_VERSION=v6.4.0
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
RUN git clone --depth 1 --branch ${UPSTREAM_VERSION} https://github.com/kubernetes-csi/external-provisioner.git .

COPY patches /patches
RUN git apply /patches/*.diff

RUN go test ./pkg/controller/

RUN GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 \
    go build -ldflags "-X main.version=${UPSTREAM_VERSION}-blockstor -extldflags -static" \
    -o /csi-provisioner ./cmd/csi-provisioner

FROM gcr.io/distroless/static:latest
COPY --from=builder /csi-provisioner /csi-provisioner
ENTRYPOINT ["/csi-provisioner"]
