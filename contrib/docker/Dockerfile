# ruxen in a container, built on Alpine and shipped on busybox. From the
# repository root:
#
#   docker build -f contrib/docker/Dockerfile -t ruxen .
#   docker run --rm -p 8080:8080 \
#       --security-opt seccomp=contrib/docker/seccomp-io_uring.json ruxen
#
# Why musl end to end: the build stage is Alpine, so the C that rustls pulls
# in (aws-lc for TLS, mimalloc on musl) is compiled against musl, and the
# binary is static. The runtime stage is busybox (musl too), so the image
# holds one static executable and no glibc at all. It is the static musl
# target of the `ruxen-x86_64-linux-musl.tar.gz` release, not a second glibc
# build.
#
# Docker's default seccomp profile denies io_uring; ruxen then runs on
# epoll, which is slower. seccomp-io_uring.json is that profile plus the
# three io_uring calls and unshare(CLONE_FILES), which gives each worker its
# own fd table: with it, ruxen runs on io_uring.
# Mount your configuration over /etc/ruxen/ruxen.conf; listen on ports
# above 1024, since the container runs as an unprivileged user.

# Dependencies first: aws-lc's CMake build is the expensive part (minutes),
# and it only has to run again when Cargo.lock changes, not on every source
# edit.
FROM rust:1.99-alpine AS deps
# monoio's driver does `use libc::statx` on unix, and libc 0.2 declares statx
# for musl only when told the musl is 1.2.3+ (Alpine's is 1.2.5): without the
# flag the dependency build stops at that missing declaration. release.yml and
# CI's `musl` job set the same variable; the build stage inherits it from here.
ENV RUST_LIBC_UNSTABLE_MUSL_V1_2_3=1
# aws-lc-sys runs CMake and compiles aws-lc (and, on musl, mimalloc) with cc.
# perl and go are not needed: without the fips feature aws-lc-sys sets
# DISABLE_PERL and DISABLE_GO. musl-dev carries the musl headers cc and
# aws-lc's CMake look for; linux-headers adds the kernel uapi ones. `file`
# is for the static check below.
RUN apk add --no-cache musl-dev cmake make gcc g++ linux-headers file
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# A throwaway crate with the real manifests: `cargo build` then compiles the
# dependency graph and nothing else, into a layer that survives source edits.
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && : > src/lib.rs
# Only the registry is a cache mount. target/ has to stay in the layer: a
# cache mount there would shadow this stage's output in the next one, which
# would recompile every dependency on a cold cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked

FROM deps AS build
# The real sources replace the stub wholesale, so this COPY invalidates from
# here on and leaves the dependency artefacts built above in target/ intact.
COPY . .
# `file` says "statically linked" only for a static binary: the check fails if
# the build linked glibc instead of musl. Its output goes through a file, not a
# pipe, because busybox's sh (Alpine's too) runs with pipefail off.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked \
    && cp target/release/ruxen /usr/local/bin/ruxen \
    && file /usr/local/bin/ruxen > /tmp/ruxen.file \
    && grep -q 'statically linked' /tmp/ruxen.file

FROM busybox:musl
COPY --from=build /usr/local/bin/ruxen /usr/local/bin/ruxen
COPY examples/minimal.conf /etc/ruxen/ruxen.conf
# nginx's mime.types, for a configuration that does `include mime.types` (#38).
COPY examples/mime.types /etc/ruxen/mime.types
# Its licence, nginx's, comes with it (#479).
COPY LICENSE NOTICE /usr/share/doc/ruxen/
# busybox's /etc/passwd has no `ruxen` entry, and `user` only applies when
# ruxen starts as root, so start as an unprivileged uid directly: the same
# 10001 the Debian image used. Nothing in the container runs as root.
#
# Request bodies spill to `mkdtemp($TMPDIR/ruxen-<pid>-…)` (#246), so /tmp
# has to be writable by that uid; busybox's is 1777.
USER 10001:10001
EXPOSE 8080
# SIGQUIT is the graceful stop (requests in flight finish); `docker stop`
# sends SIGKILL after its timeout.
STOPSIGNAL SIGQUIT
CMD ["ruxen", "-c", "/etc/ruxen/ruxen.conf"]
