#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${DIR}/target"
mkdir -p "${OUT_DIR}"

ARCH_INC="/usr/include/$(uname -m)-linux-gnu"
clang -O2 -g -target bpf -Wall -Werror \
  -I"${DIR}/src" \
  -idirafter "${ARCH_INC}" \
  -c "${DIR}/src/relay_tc.bpf.c" \
  -o "${OUT_DIR}/iroh-relay-ebpf.o"

bpftool btf dump file "${OUT_DIR}/iroh-relay-ebpf.o" format c >/dev/null
echo "Built ${OUT_DIR}/iroh-relay-ebpf.o cleanly (BTF verified)"
