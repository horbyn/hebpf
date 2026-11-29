// clang-format off
#include "traffic.h"
#include <bpf/bpf.h>
#include <vector>
#include "generated/ebpf_prog_map.h"
#include "src/data/kernel_data.h"
#include "src/data/metrics.h"
#include "src/fd/fd_if.h"
// clang-format on

namespace {

// counter 回绕或 map 被重建时，把当前值当作本周期增量
unsigned long long counterDelta(unsigned long long current, unsigned long long previous) {
  return current >= previous ? current - previous : current;
}

} // namespace

namespace hebpf {
namespace services {
namespace traffic {

Traffic::Traffic(std::unique_ptr<traffic_bpf> skel)
    : ebpf::EbpfSkelIf<traffic_bpf>{std::move(skel)}, n_cpus_{libbpf_num_possible_cpus()} {}

/**
 * @brief 获取流量采集程序的名称
 *
 * @return std::string 程序名称
 */
std::string Traffic::getName() const { return std::string{TRAFFIC_TC}; }

/**
 * @brief 获取内核态程序 fd
 */
int Traffic::getRunningFd([[maybe_unused]] daemon::HookType hook_type) const {
  if (!skel_) {
    return FD_INVALID;
  }
  return bpf_program__fd(skel_->progs.hebpf_traffic_tc_ingress);
}

/**
 * @brief 流量采集程序无需额外配置
 */
bool Traffic::onConfigUpdate([[maybe_unused]] const nlohmann::json &config) { return true; }

/**
 * @brief 读取内核态累计计数器，转换为 Prometheus counter 增量
 *
 * @note 内核态只在每个包触发时更新 per-CPU map；用户态按自身周期读取，
 * @note 通过与上次读数的差值上报  Prometheus
 *
 * @return nlohmann::json 指标对象
 */
nlohmann::json Traffic::getPrometheusStatus() {
  Metrics metrics{};
  metrics.service_ = getName();

  if (!skel_ || n_cpus_ <= 0) {
    return metrics;
  }

  int map_fd = bpf_map__fd(skel_->maps.hebpf_traffic);
  if (map_fd < 0) {
    return metrics;
  }

  std::map<std::uint32_t, traffic_counts_t> current{}; // 网卡索引为 key
  std::uint32_t prev_key = 0;
  bool first = true;
  while (true) {
    const void *lookup_key = first ? nullptr : static_cast<const void *>(&prev_key);
    std::uint32_t key = 0;
    if (bpf_map_get_next_key(map_fd, lookup_key, &key) != 0) {
      break;
    }
    first = false;
    prev_key = key;

    std::vector<traffic_counts_t> per_cpu(n_cpus_);
    if (bpf_map_lookup_elem(map_fd, &key, per_cpu.data()) != 0) {
      continue;
    }

    traffic_counts_t sum{};
    for (const auto &value : per_cpu) {
      sum.byte_rx += value.byte_rx;
      sum.packet_rx += value.packet_rx;
    }
    current[key] = sum;
  }

  const std::string service_name{getName()};
  for (const auto &[ifindex, now] : current) {
    traffic_counts_t before{};
    auto iter = last_.find(ifindex);
    if (iter != last_.end()) {
      before = iter->second;
    }
    last_[ifindex] = now;

    const unsigned long long byte_delta = counterDelta(now.byte_rx, before.byte_rx);
    const unsigned long long packet_delta = counterDelta(now.packet_rx, before.packet_rx);
    if (byte_delta == 0 && packet_delta == 0) {
      continue;
    }

    const KernelData::KernelDataMap labels{
        {"ifindex", std::to_string(ifindex)},
        {"service", service_name},
        {"direction", "ingress"},
    };

    if (byte_delta > 0) {
      metrics.metrics_.push_back(KernelData{MetricType::COUNTER, "byte_rx_total",
                                            static_cast<double>(byte_delta), labels});
    }
    if (packet_delta > 0) {
      metrics.metrics_.push_back(KernelData{MetricType::COUNTER, "packet_rx_total",
                                            static_cast<double>(packet_delta), labels});
    }
  }

  return metrics;
}

} // namespace traffic
} // namespace services
} // namespace hebpf

/**
 * @brief 动态库导出接口：用来返回 eBPF 对象
 *
 * @return std::unique_ptr<hebpf::ebpf::EbpfIf> 对象
 */
extern "C" std::unique_ptr<hebpf::ebpf::EbpfIf> create_service() {
  return std::make_unique<hebpf::services::traffic::Traffic>();
}
