#!/bin/bash
set -e

if [ "$EUID" -ne 0 ]; then
  echo "错误: 请使用 root 权限运行 (sudo ./install.sh)"
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "错误: 未找到 systemctl，本安装脚本仅支持 systemd 宿主机"
  exit 1
fi

# 前置条件检查
if [ "$(uname -s)" != "Linux" ]; then
  echo "错误: 仅支持 Linux 部署，当前系统: $(uname -s)"
  exit 1
fi

MACHINE_ARCH=$(uname -m)
case "$MACHINE_ARCH" in
  x86_64 | aarch64 | arm64) ;;
  *)
    echo "错误: 不支持的架构 ${MACHINE_ARCH}（仅支持 x86_64 / aarch64）"
    exit 1
    ;;
esac

KERNEL_RELEASE=$(uname -r)
if [[ "$KERNEL_RELEASE" =~ ^([0-9]+)\.([0-9]+) ]]; then
  KERNEL_MAJOR="${BASH_REMATCH[1]}"
  KERNEL_MINOR="${BASH_REMATCH[2]}"
  if ((KERNEL_MAJOR < 5 || (KERNEL_MAJOR == 5 && KERNEL_MINOR < 15))); then
    echo "错误: 内核版本 ${KERNEL_RELEASE} 过低，要求 >= 5.15"
    exit 1
  fi
else
  echo "错误: 无法解析内核版本: ${KERNEL_RELEASE}"
  exit 1
fi

if [ ! -r /sys/kernel/btf/vmlinux ]; then
  echo "错误: 未找到 /sys/kernel/btf/vmlinux，内核未开启 BTF"
  exit 1
fi

echo "前置条件检查通过: Linux ${MACHINE_ARCH}, kernel ${KERNEL_RELEASE}, BTF 可用"

INSTALL_DIR="@INSTALL_DIR@"

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

BIN_DIR="$INSTALL_DIR/bin"
CONF_DIR="$INSTALL_DIR/conf"
LIB_DIR="$INSTALL_DIR/lib"
EBPF_CONF_DIR="$CONF_DIR/ebpf"
LOG_DIR="$INSTALL_DIR/logs"
SERVICE_NAME="hebpf.service"
SERVICE_DEST="/etc/systemd/system/$SERVICE_NAME"
CONF_FILE="$CONF_DIR/hebpf.yaml"

# 检查指定 TCP 端口是否空闲
check_port_free() {
  local port="$1"
  local in_use=0

  if command -v ss >/dev/null 2>&1; then
    if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$"; then
      in_use=1
    fi
  elif command -v netstat >/dev/null 2>&1; then
    if netstat -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$"; then
      in_use=1
    fi
  else
    echo "警告: 未找到 ss/netstat，跳过端口 ${port} 占用检查"
    return 0
  fi

  if [ "$in_use" -eq 1 ]; then
    echo "错误: 端口 ${port} 已被占用，请先释放端口后再安装"
    return 1
  fi
  return 0
}

SERVICE_WAS_ACTIVE=0
if systemctl is-active --quiet "$SERVICE_NAME"; then
  SERVICE_WAS_ACTIVE=1
  echo "正在停止已有 hebpf 服务..."
  systemctl stop "$SERVICE_NAME"
fi

if ! check_port_free 8080 || ! check_port_free 9999; then
  if [ "$SERVICE_WAS_ACTIVE" -eq 1 ]; then
    echo "正在恢复原有 hebpf 服务..."
    systemctl start "$SERVICE_NAME"
  fi
  exit 1
fi

echo "正在创建安装目录..."
mkdir -p "$BIN_DIR" "$CONF_DIR" "$LIB_DIR" "$EBPF_CONF_DIR" "$LOG_DIR"

echo "正在安装二进制文件..."
install -m 0755 "$SCRIPT_DIR/hebpf" "$BIN_DIR/hebpf.tmp"
mv -f "$BIN_DIR/hebpf.tmp" "$BIN_DIR/hebpf"

if [ -f "$CONF_FILE" ]; then
  echo "检测到已有配置文件，保留不覆盖: $CONF_FILE"
else
  echo "正在生成默认配置文件..."
  (
    cd "$CONF_DIR"
    "$BIN_DIR/hebpf" --get-conf
  )
fi

echo "正在安装 systemd 服务..."
install -m 0644 "$SCRIPT_DIR/$SERVICE_NAME" "$SERVICE_DEST"

echo "重新加载 systemd 并设置开机自启..."
systemctl daemon-reload
systemctl enable "$SERVICE_NAME"

if [ "$SERVICE_WAS_ACTIVE" -eq 1 ]; then
  echo "正在重启 hebpf 服务..."
  systemctl restart "$SERVICE_NAME"
fi

echo "=========================================="
echo "✅ 安装完成！"
echo "安装目录: $INSTALL_DIR"
echo "配置文件: $CONF_FILE"
echo "eBPF 动态库目录: $LIB_DIR（安装 hebpf-ebpf 包后放入 .so）"
echo "eBPF 配置目录: $EBPF_CONF_DIR"
echo ""
echo "启动服务: systemctl start hebpf"
echo "查看状态: systemctl status hebpf"
echo "查看日志: tail -f $LOG_DIR/hebpf.log"
echo "=========================================="
