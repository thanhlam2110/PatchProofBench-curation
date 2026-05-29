FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates git curl wget python3 python3-pip \
    build-essential clang lldb llvm make cmake pkg-config autoconf automake libtool \
    gdb valgrind strace \
    && rm -rf /var/lib/apt/lists/*

ENV CC=clang
ENV CXX=clang++
ENV CFLAGS="-fsanitize=address -g -O1"
ENV CXXFLAGS="-fsanitize=address -g -O1"
ENV ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:symbolize=1"

WORKDIR /workspace
CMD ["bash"]
