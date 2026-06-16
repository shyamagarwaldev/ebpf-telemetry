FROM ubuntu:22.04 AS builder

RUN apt-get update && apt-get install -y \
    clang \
    llvm \
    libbpf-dev \
    && apt-get clean

WORKDIR /build

COPY vmlinux.h .
COPY rtt-matrix.bpf.c .


RUN clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c rtt-matrix.bpf.c -o rtt-matrix.bpf.o

FROM ghcr.io/cloudflare/ebpf_exporter:v2.4.1

WORKDIR /examples

# Copy the metrics configuration file and the pre-compiled binary object file here
COPY rtt-matrix.yaml .
COPY --from=builder /build/rtt-matrix.bpf.o .

# Run the exporter using the /examples directory context
ENTRYPOINT ["/ebpf_exporter", "--config.dir=/examples", "--config.names=rtt-matrix", "--web.listen-address=:9435"]