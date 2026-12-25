#!/bin/bash
# 构建依赖安装脚本
# 开发容器（deploy/dev/Dockerfile）与 CI 共用同一份依赖清单
set -e

# 容器内是 root，CI runner 上是普通用户
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

export DEBIAN_FRONTEND=noninteractive

# 编译本项目必需的依赖
DEPS_BUILD=(
  build-essential
  cmake
  clang
  git
  pkg-config
  libelf-dev
  zlib1g-dev
  libboost-all-dev
  libssl-dev
  ca-certificates
  gcovr
  valgrind
)

# 仅开发容器需要的工具
DEPS_DEV=(
  gdb
  sudo
  vim
  wget
  curl
  systemd
  init
  plocate
  language-pack-en
  tree
  zsh
  ethtool
  iputils-ping
  iproute2
  tcpdump
  lsof
  iptables
  sysstat
)

usage() {
  echo "用法: $0 [--dev]"
  echo "  默认只安装编译依赖（CI 使用）"
  echo "  --dev 额外安装开发调试工具（deploy/dev/Dockerfile 使用）"
}

WITH_DEV=0
for arg in "$@"; do
  case "$arg" in
    --dev) WITH_DEV=1 ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数: $arg"
      usage
      exit 1
      ;;
  esac
done

PKGS=("${DEPS_BUILD[@]}")
if [ "$WITH_DEV" -eq 1 ]; then
  PKGS+=("${DEPS_DEV[@]}")
fi

# apt 选项说明：
#   Acquire::Retries        网络抖动时自动重试
#   Acquire::Languages=none 不下载 Translation-* 索引。既加快更新，也能避开
#                           ports.ubuntu.com 上 "File has unexpected size ...
#                           Mirror sync in progress?" 这类索引不一致导致的失败
APT_OPTS=(-o Acquire::Retries=3 -o Acquire::Languages=none)

echo "安装依赖（共 ${#PKGS[@]} 个包，dev 模式: ${WITH_DEV}）"
$SUDO apt-get "${APT_OPTS[@]}" update
$SUDO apt-get "${APT_OPTS[@]}" install -y --no-install-recommends "${PKGS[@]}"
