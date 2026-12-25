#!/bin/bash
set -e

INSTALL_DIR="/usr/local/hebpf/monitoring"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [ ! -f "$INSTALL_DIR/docker-compose.yml" ]; then
  echo "错误: 未找到 $INSTALL_DIR/docker-compose.yml，请先执行 install.sh"
  exit 1
fi

if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(docker-compose)
else
  echo "错误: 未找到 docker compose（Docker Compose v2 插件或 docker-compose）"
  exit 1
fi

PURGE=0
ARGS=()
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    *) ARGS+=("$arg") ;;
  esac
done

if [ "$PURGE" -eq 1 ] && [ "$EUID" -ne 0 ]; then
  echo "错误: --purge 需要 root 权限 (sudo ./uninstall.sh --purge)"
  exit 1
fi

cd "$INSTALL_DIR"
if [ -f "$INSTALL_DIR/.env" ]; then
  "${COMPOSE_CMD[@]}" --env-file "$INSTALL_DIR/.env" down "${ARGS[@]}"
else
  "${COMPOSE_CMD[@]}" down "${ARGS[@]}"
fi

if [ "$PURGE" -eq 1 ]; then
  echo "正在删除持久化数据目录 $INSTALL_DIR/data ..."
  rm -rf "$INSTALL_DIR/data"
fi

echo "✅ 监控组件已停止（配置保留在 $INSTALL_DIR；持久化数据位于 $INSTALL_DIR/data）"
