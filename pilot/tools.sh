#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Download into a new private directory. Never install a package or service.
set -euo pipefail
umask 077
test "$(id -u)" != 0
test "$(uname -sm)" = 'Linux x86_64'
mkdir "${1:?supply a new tool directory}"
cd "$1"
fetch() {
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$1" -o "$2"
  printf '%s  %s\n' "$3" "$2" | sha256sum -c -
}
fetch https://github.com/openbao/openbao/releases/download/v2.7.4/openbao_2.7.4_linux_amd64.tar.gz bao.tgz 07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4
fetch https://download.evolveum.com/midpoint/4.8.16/midpoint-4.8.16-dist.tar.gz midpoint.tar.gz fdebfb26447babed88fbcd36955c598bc83b8ac975daf0b093e7d335df9efae0
fetch https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jre_x64_linux_hotspot_17.0.21.1_2.tar.gz jre.tgz 5a092a0bc21de4c3d855480edd7945be9cfe157b38cdb84dac280511893bb009
fetch https://github.com/bytecodealliance/wasmtime/releases/download/v51.0.2/wasmtime-v51.0.2-x86_64-linux.tar.xz wasmtime.tar.xz e612cc8230a5c48671944e35d5f49ebe485c4280ab5caed201ec52b6e5f6ebfe
mkdir jre
tar xzf bao.tgz bao
tar xzf midpoint.tar.gz
tar xzf jre.tgz --strip-components=1 -C jre
tar xJf wasmtime.tar.xz --strip-components=1 wasmtime-v51.0.2-x86_64-linux/wasmtime
