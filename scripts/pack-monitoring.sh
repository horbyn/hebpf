#!/bin/bash

set -e

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(dirname "$SCRIPT_DIR")
SRC_DIR="$ROOT_DIR/deploy/monitoring"
OUT_DIR="${1:-$(pwd)/packages}"

TAG="${TAG:-$(git -C "$ROOT_DIR" describe --tags --exact-match 2>/dev/null ||
  git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null ||
  echo "nogit")}"
PKG_DIR_NAME="hebpf-monitoring-${TAG}"

mkdir -p "$OUT_DIR"

TMP_DIR=$(mktemp -d)
cleanup() {
  local exit_code=$?
  if [ $exit_code -eq 0 ]; then
    rm -rf "$TMP_DIR"
  else
    echo "⚠️ 打包过程中出现错误，退出码: $exit_code"
    echo "⚠️ 临时目录已保留以供排查: $TMP_DIR"
  fi
}
trap cleanup EXIT

check_file() {
  if [ ! -f "$1" ]; then
    echo "错误: 找不到文件 $1"
    exit 1
  fi
}

check_file "$SRC_DIR/docker-compose.yml"
check_file "$SRC_DIR/.env.example"
check_file "$SRC_DIR/install.sh"
check_file "$SRC_DIR/uninstall.sh"
check_file "$SRC_DIR/prometheus/prometheus.yml"
check_file "$SRC_DIR/prometheus/targets/nodes.yml"
check_file "$SRC_DIR/loki/config.yml"
check_file "$SRC_DIR/grafana/provisioning/datasources/datasources.yml"
check_file "$SRC_DIR/grafana/provisioning/dashboards/dashboards.yml"

mkdir -p "$TMP_DIR/$PKG_DIR_NAME"
cp -a "$SRC_DIR/." "$TMP_DIR/$PKG_DIR_NAME/"
chmod +x "$TMP_DIR/$PKG_DIR_NAME/install.sh" "$TMP_DIR/$PKG_DIR_NAME/uninstall.sh"

tar -czf "$OUT_DIR/${PKG_DIR_NAME}.tar.gz" -C "$TMP_DIR" "$PKG_DIR_NAME"
echo "✅ 成功打包: $OUT_DIR/${PKG_DIR_NAME}.tar.gz"
