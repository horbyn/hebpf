#!/bin/bash
set -e

if [ "$EUID" -ne 0 ]; then
  echo "错误: 请使用 root 权限运行 (sudo ./install.sh)"
  exit 1
fi

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
INSTALL_DIR="/usr/local/hebpf/monitoring"
DATA_DIR="$INSTALL_DIR/data"

if ! command -v docker >/dev/null 2>&1; then
  echo "错误: 未找到 docker，请先在宿主机安装 Docker Engine"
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

echo "正在安装监控组件配置到 $INSTALL_DIR ..."
mkdir -p \
  "$INSTALL_DIR" \
  "$INSTALL_DIR/prometheus/targets" \
  "$INSTALL_DIR/loki" \
  "$INSTALL_DIR/grafana/provisioning/datasources" \
  "$INSTALL_DIR/grafana/provisioning/dashboards" \
  "$INSTALL_DIR/grafana/dashboards" \
  "$DATA_DIR/prometheus" \
  "$DATA_DIR/grafana" \
  "$DATA_DIR/loki"

if [ "$SCRIPT_DIR" != "$INSTALL_DIR" ]; then
  cp -a "$SCRIPT_DIR/docker-compose.yml" "$INSTALL_DIR/"
  cp -a "$SCRIPT_DIR/.env.example" "$INSTALL_DIR/"
  cp -a "$SCRIPT_DIR/install.sh" "$SCRIPT_DIR/uninstall.sh" "$INSTALL_DIR/"
  cp -a "$SCRIPT_DIR/prometheus/prometheus.yml" "$INSTALL_DIR/prometheus/"
  cp -a "$SCRIPT_DIR/loki/config.yml" "$INSTALL_DIR/loki/"
  cp -a "$SCRIPT_DIR/grafana/provisioning/datasources/datasources.yml" \
    "$INSTALL_DIR/grafana/provisioning/datasources/"
  cp -a "$SCRIPT_DIR/grafana/provisioning/dashboards/dashboards.yml" \
    "$INSTALL_DIR/grafana/provisioning/dashboards/"
  cp -a "$SCRIPT_DIR/grafana/dashboards/." "$INSTALL_DIR/grafana/dashboards/"
fi

if [ ! -f "$INSTALL_DIR/.env" ]; then
  cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env"
fi
if [ ! -f "$INSTALL_DIR/prometheus/targets/nodes.yml" ]; then
  cp "$SCRIPT_DIR/prometheus/targets/nodes.yml" "$INSTALL_DIR/prometheus/targets/nodes.yml"
fi

# 容器默认运行用户：Prometheus=nobody(65534)，Grafana=472，Loki=10001
chown -R 65534:65534 "$DATA_DIR/prometheus"
chown -R 472:0 "$DATA_DIR/grafana"
chown -R 10001:10001 "$DATA_DIR/loki"

cd "$INSTALL_DIR"
echo "正在启动 hebpf 控制面监控组件（Prometheus / Loki / Grafana）..."
"${COMPOSE_CMD[@]}" --env-file "$INSTALL_DIR/.env" up -d --force-recreate

CONTROL_PLANE_IP=$(sed -n 's/^CONTROL_PLANE_IP=//p' "$INSTALL_DIR/.env" | tail -n 1 | tr -d "[:space:]\"'")
CONTROL_PLANE_IP=${CONTROL_PLANE_IP:-127.0.0.1}

HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ -z "$HOST_IP" ]; then
  HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null |
    awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}')
fi
if [ -z "$HOST_IP" ]; then
  HOST_IP=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "127.0.0.1")
fi

DISPLAY_IP="$CONTROL_PLANE_IP"
if [ "$DISPLAY_IP" = "0.0.0.0" ]; then
  DISPLAY_IP="$HOST_IP"
fi

echo "=========================================="
echo "✅ 监控组件已启动"
echo "安装目录: $INSTALL_DIR"
echo "控制面监听 IP: $CONTROL_PLANE_IP"
echo "宿主机 IP: $HOST_IP"
echo "Prometheus: http://${DISPLAY_IP}:9090"
echo "Grafana:    http://${DISPLAY_IP}:3000  (默认 admin / admin)"
echo "Loki:       http://${DISPLAY_IP}:3100"
echo ""
echo "抓取目标: $INSTALL_DIR/prometheus/targets/nodes.yml"
if [ "$CONTROL_PLANE_IP" = "127.0.0.1" ]; then
  echo "提示: 当前控制面仅监听本机回环地址；如需从其他节点访问或单独部署控制面，请修改："
  echo "  1) $INSTALL_DIR/.env 中 CONTROL_PLANE_IP=${HOST_IP}（或控制面节点 IP）"
  echo "  2) $INSTALL_DIR/prometheus/targets/nodes.yml 中目标为数据面节点 IP:8080"
  echo "  3) 数据面 hebpf.yaml 中 loki.host 为控制面节点 IP（启用 Loki 时）"
  echo "  修改后重新执行 sudo ./install.sh"
else
  echo "提示: 控制面监听 ${CONTROL_PLANE_IP}；若控制面与数据面不在同一节点，请确认："
  echo "  1) $INSTALL_DIR/prometheus/targets/nodes.yml 指向数据面节点 IP:8080"
  echo "  2) 数据面 hebpf.yaml 中 loki.host 指向 ${CONTROL_PLANE_IP}（启用 Loki 时）"
fi
echo "停止: $INSTALL_DIR/uninstall.sh"
echo "=========================================="
