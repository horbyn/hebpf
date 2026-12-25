# hebpf

hebpf 即 Home of eBPF，一个管理 eBPF 全生命周期的项目。核心服务 hebpf.service 通过 systemd 管理，作为数据面运行在一个或多个节点上，Prometheus / Grafana / Loki 作为控制面（暂时仅作输出数据面数据功能）以容器方式部署在单个节点（暂时是这个考虑）上。两者可以同节点部署，也可以分开部署

## 交付方式

| 产物 | 生成方式 | 内容 | 部署方式 |
| --- | --- | --- | --- |
| `hebpf-<tag>-linux-<arch>.tar.gz` | `scripts/pack.sh` | 核心服务二进制、systemd unit、install/uninstall 脚本 | 数据面节点 systemd |
| `hebpf-ebpf-<tag>-linux-<arch>.tar.gz` | `scripts/pack.sh` | 各 eBPF 程序动态库 `.so` | 数据面节点 `/usr/local/hebpf/lib/` |
| `hebpf-monitoring-<tag>.tar.gz` | `scripts/pack-monitoring.sh` | Prometheus / Loki / Grafana 的 compose 与配置文件 | 控制面节点 Docker |

- hebpf.service 本体为数据面节点 tarball + systemd 部署
- 核心服务组件包与 eBPF 组件包分开交付，这是为了服务开发与 eBPF 开发可以独立 CICD
- 监控组件（Prometheus / Grafana / Loki）使用容器，作为**控制面**整体部署在单个节点（**因为本人工作经历仅为数据面开发，是控制面菜鸡，暂时不想管控制面怎么做高可用部署**）上；数据面 hebpf 是 systemd 管理的服务。两者可以部署在同一节点，也可以分开部署
- `deploy/dev/` 下的 `Dockerfile` 与 `docker-compose.yml` 仅用于本地开发/联调，不作为交付方式

## 一、开发容器

`deploy/dev/docker-compose.yml` 只用于本地开发/联调（dev 容器 + 监控 + 测试后端）
编译依赖清单 `deploy/deps.sh` 由开发容器与 CI 共用

## 二、编译项目与本地打包

```bash
bash deploy/deps.sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(getconf _NPROCESSORS_ONLN)"

bash scripts/pack.sh              # 生成核心服务包与 eBPF 包
bash scripts/pack-monitoring.sh   # 生成监控容器交付包
```

产物默认输出到当前目录的 `packages/`；CI 发布流水线会把 `dist/*.tar.gz` 一并上传到 Release

## 三、部署 hebpf

前置条件（`install.sh` 启动时会自动检查，不满足会直接退出）：

- Linux x86_64 或 aarch64，内核 >= 5.15 且开启 BTF（存在 `/sys/kernel/btf/vmlinux`）
- systemd，root 权限
- 8080（Prometheus 指标）与 9999（debug server，默认仅本机）端口未被占用

### 1. 安装核心服务包

```bash
tar -xzf hebpf-<tag>-linux-<arch>.tar.gz
cd hebpf
sudo ./install.sh
```

安装后的目录布局：

```text
/usr/local/hebpf/
├── bin/hebpf
├── conf/hebpf.yaml       # 首次安装自动生成，升级时保留不覆盖
├── conf/ebpf/            # eBPF 程序 JSON 配置（由 eBPF 包提供）
├── lib/                  # eBPF 动态库 .so（由 eBPF 包提供）
├── logs/hebpf.log
└── monitoring/           # 监控控制面配置与数据（由 hebpf-monitoring 包安装）
```

默认配置已开启 Prometheus（监听 `0.0.0.0:8080`）和本机 debug server（`127.0.0.1:9999`）

### 2. 安装 eBPF 包

eBPF 包保持只包含 `.so` 动态库，解压后拷贝到标准目录：

```bash
tar -xzf hebpf-ebpf-<tag>-linux-<arch>.tar.gz
sudo install -m 0644 hebpf-ebpf-*/libhebpf*.so /usr/local/hebpf/lib/
```

把各程序需要的 JSON 配置放到 `/usr/local/hebpf/conf/ebpf/`，然后编辑
`/usr/local/hebpf/conf/hebpf.yaml`。配置中的 `lib` 和 `config` 相对路径以**主配置文件所在目录**
（即 `/usr/local/hebpf/conf/`）为基准，也支持绝对路径：

```yaml
ebpf:
  TOP_Sched_Switch:
    lib: ../lib/libhebpf_top_sched_switch.so
    config: ebpf/runqlat.json
    order: 1
  RUNQLAT_Sched:
    lib: ../lib/libhebpf_runqlat_sched.so
    order: 2
  IOTRACE_Block:
    lib: ../lib/libhebpf_iotrace_block.so
    order: 3
  TRAFFIC_TC:
    lib: ../lib/libhebpf_traffic_tc.so
    ifindex: 2        # 通过 ip -o link 查看实际网卡 ifindex
    order: 4
  TCPCONN_TC:
    lib: ../lib/libhebpf_tcpconn_tc.so
    ifindex: 2
    order: 5
```

启动并验证：

```bash
sudo systemctl enable --now hebpf
systemctl status hebpf
tail -f /usr/local/hebpf/logs/hebpf.log
curl http://127.0.0.1:8080/metrics
```

### 3. 升级与卸载

```bash
# 升级核心服务：替换二进制、保留现有配置；服务运行中会自动重启
tar -xzf hebpf-<tag>-linux-<arch>.tar.gz
sudo ./hebpf/install.sh

# 升级 eBPF：替换 .so 后重启服务
sudo install -m 0644 hebpf-ebpf-*/libhebpf*.so /usr/local/hebpf/lib/
sudo systemctl restart hebpf

# 卸载（移除 systemd unit 与整个 /usr/local/hebpf，包括 eBPF 库和配置）
cd hebpf && sudo ./uninstall.sh
```

## 四、控制面监控（Prometheus / Grafana / Loki 容器交付）

监控组件作为控制面整体部署在单个节点的 Docker 上，使用 `network_mode: host` 直接监听节点 IP。安装脚本会把配置安装到 `/usr/local/hebpf/monitoring`，
所有配置文件与持久化数据都通过绝对路径挂载：

```text
/usr/local/hebpf/monitoring/
├── docker-compose.yml
├── .env                              # CONTROL_PLANE_IP，默认 127.0.0.1
├── prometheus/
│   ├── prometheus.yml
│   └── targets/nodes.yml             # Prometheus 抓取目标，默认 127.0.0.1:8080
├── loki/config.yml
├── grafana/
│   ├── provisioning/datasources/datasources.yml
│   ├── provisioning/dashboards/dashboards.yml
│   └── dashboards/hebpf.json
└── data/                             # 持久化数据
    ├── prometheus/
    ├── grafana/
    └── loki/
```

部署命令：

```bash
tar -xzf hebpf-monitoring-<tag>.tar.gz
cd hebpf-monitoring-<tag>
sudo ./install.sh
```

安装脚本会：

1. 将 compose 与配置复制到 `/usr/local/hebpf/monitoring`
2. 首次生成 `/usr/local/hebpf/monitoring/.env` 与 `prometheus/targets/nodes.yml`（后续安装保留已有修改）
3. 创建并授权持久化目录 `/usr/local/hebpf/monitoring/data/{prometheus,grafana,loki}`
4. 启动容器并输出宿主机 IP 与访问地址

### 场景 A：控制面与数据面同节点部署（默认）

```mermaid
flowchart TB
  subgraph CP["控制面容器（host 网络）"]
    G["Grafana<br/>127.0.0.1:3000"]
    P["Prometheus<br/>127.0.0.1:9090"]
    L["Loki<br/>127.0.0.1:3100"]
    G --> P
    G --> L
  end

  subgraph DP["数据面（systemd 服务）"]
    H["hebpf<br/>0.0.0.0:8080"]
  end

  P -->|"scrape 127.0.0.1:8080"| H
  H -.->|"logs（可选）"| L

```

无需修改任何配置：

- `.env` 中 `CONTROL_PLANE_IP=127.0.0.1`
- `prometheus/targets/nodes.yml` 中目标为 `127.0.0.1:8080`
- Prometheus / Grafana / Loki 只监听本机回环地址，Prometheus 直接抓取本机 hebpf 的 8080 端口
- 如需从其他机器访问 Grafana/Prometheus，把 `.env` 中 `CONTROL_PLANE_IP` 改为本机 IP 后重新执行 `sudo ./install.sh`

### 场景 B：控制面单独节点部署（数据面节点运行 hebpf）

```mermaid
flowchart TB
  subgraph CPN["控制面节点 192.168.10.20"]
    G["Grafana<br/>192.168.10.20:3000"]
    P["Prometheus<br/>192.168.10.20:9090"]
    L["Loki<br/>192.168.10.20:3100"]
    G --> P
    G --> L
  end

  subgraph DPN["数据面节点 192.168.10.10"]
    H["hebpf<br/>0.0.0.0:8080"]
  end

  P -->|"scrape 192.168.10.10:8080"| H
  H -.->|"logs（可选）"| L

```

假设控制面节点 IP 为 `192.168.10.20`，数据面节点 IP 为 `192.168.10.10`，需要修改三处：

1. **控制面节点** `/usr/local/hebpf/monitoring/.env`：
   ```dotenv
   CONTROL_PLANE_IP=192.168.10.20
   ```
   Prometheus / Grafana / Loki 将监听该 IP，Grafana 数据源地址也会自动跟随该 IP
2. **控制面节点** `/usr/local/hebpf/monitoring/prometheus/targets/nodes.yml`：
   ```yaml
   - targets:
       - '192.168.10.10:8080'
   ```
3. **数据面节点** `/usr/local/hebpf/conf/hebpf.yaml`：
   ```yaml
   prometheus:
     enabled: true
     listen: 0.0.0.0:8080   # 或 192.168.10.10:8080，保证控制面可访问
   loki:
     enabled: true          # 如启用日志
     host: 192.168.10.20    # 控制面节点 IP
     port: 3100
   ```

控制面修改完成后在控制面节点重新执行：

```bash
cd /usr/local/hebpf/monitoring
sudo ./install.sh
```

防火墙放行：

- 数据面节点允许控制面节点访问 TCP 8080（Prometheus 抓取指标）
- 控制面节点允许管理员访问 TCP 3000 / 9090；启用 Loki 时允许数据面节点访问 TCP 3100

### 访问地址与端口

| 组件 | 监听地址 | 说明 |
| --- | --- | --- |
| Prometheus | `${CONTROL_PLANE_IP}:9090` | 抓取目标见 `prometheus/targets/nodes.yml` |
| Grafana | `${CONTROL_PLANE_IP}:3000` | 默认 `admin / admin`，首次登录请修改 |
| Loki | `${CONTROL_PLANE_IP}:3100` | gRPC 端口 9096 |

`install.sh` 会自动探测并输出宿主机 IP，方便判断是否需要调整 `CONTROL_PLANE_IP`

### 停止与清理

```bash
cd /usr/local/hebpf/monitoring
sudo ./uninstall.sh           # 停止容器，保留配置与持久化数据
sudo ./uninstall.sh --purge   # 停止容器并删除 /usr/local/hebpf/monitoring/data
```

常用运维命令：

```bash
cd /usr/local/hebpf/monitoring
docker compose --env-file .env ps
docker compose --env-file .env logs -f prometheus
```
