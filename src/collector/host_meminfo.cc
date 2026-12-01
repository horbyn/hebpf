// clang-format off
#include "host_meminfo.h"
#include <ctime>
#include <fstream>
#include <sstream>
#include <string_view>
#include "src/data/kernel_data.h"
// clang-format on

namespace hebpf {
namespace collector {

namespace {

constexpr std::uint64_t KILO_BYTE = 1024ULL;
constexpr std::string_view PATH_HOST_MEMINFO{"/proc/meminfo"};

/**
 * @brief 无符号减法，避免出现负值
 *
 * @param lhs 减数
 * @param rhs 被减数
 * @return std::uint64_t 差值
 */
std::uint64_t subtract(std::uint64_t lhs, std::uint64_t rhs) { return lhs > rhs ? lhs - rhs : 0; }

} // namespace

/**
 * @brief 解析 /proc/meminfo
 *
 * @note 除 HugePages_* 等字段外，其余字段单位均为 kB（1024 字节）
 * @return 字段名到字节数的映射，读取失败时返回空表
 */
std::unordered_map<std::string, std::uint64_t> HostMeminfo::readMeminfo() {
  std::unordered_map<std::string, std::uint64_t> result{};

  std::ifstream file{std::string{PATH_HOST_MEMINFO}};
  if (!file.is_open()) {
    return result;
  }

  std::string line{};
  while (std::getline(file, line)) {
    auto pos = line.find(':');
    if (pos == std::string::npos) {
      continue;
    }

    std::string key = line.substr(0, pos);
    std::istringstream rest{line.substr(pos + 1)};
    std::uint64_t value = 0;
    std::string unit{};
    if (!(rest >> value)) {
      continue;
    }
    if ((rest >> unit) && unit == "kB") {
      value *= KILO_BYTE;
    }
    result.emplace(std::move(key), value);
  } // end while()

  return result;
}

/**
 * @brief 检测 /proc/meminfo 是否被 lxcfs 虚拟化
 *
 * @note 命中时读到的是容器内存而不是宿主机内存，需要在上报时标记出来
 * @return true 已被虚拟化；false 为内核全局视图
 */
bool HostMeminfo::virtualizedByLxcfs() {
  std::ifstream file{"/proc/self/mountinfo"};
  if (!file.is_open()) {
    return false;
  }

  std::string line{};
  while (std::getline(file, line)) {
    if (line.find("lxcfs") != std::string::npos &&
        line.find(std::string{PATH_HOST_MEMINFO}) != std::string::npos) {
      return true;
    }
  }

  return false;
}

/**
 * @brief 采集宿主机内存利用率
 *
 * @note MemUsed = MemTotal - MemAvailable
 * @note MemUtilization = MemUsed / MemTotal * 100
 * @note 读取或解析失败时只累加错误计数，不抛出业务异常
 * @return 可直接推入监控队列的指标集合
 */
Metrics HostMeminfo::collect() const {
  Metrics metrics{};
  metrics.service_ = "MEM_Host";

  const auto meminfo = readMeminfo();
  const auto get = [&meminfo](const char *key) -> std::uint64_t {
    auto iter = meminfo.find(key);
    return iter == meminfo.end() ? 0 : iter->second;
  };

  const auto total = get("MemTotal");
  if (total == 0) {
    // /proc/meminfo 不可用或内容异常，只上报失败计数，避免除零和错误数据
    metrics.metrics_.push_back(
        KernelData{MetricType::COUNTER, "hebpf_mem_scrape_errors_total", 1, {}});
    return metrics;
  }

  auto available = get("MemAvailable");
  if (available == 0) {
    // 内核 < 3.14 没有 MemAvailable，用以下方法代替
    // 参考 https://kernel-internals.org/mm/understanding-proc-meminfo/#memfree-vs-memavailable
    available = subtract(get("MemFree") + get("Buffers") + get("Cached") + get("SReclaimable"),
                         get("Shmem"));
  }
  if (available > total) {
    available = total;
  }

  const auto used = total - available;
  const auto swap_total = get("SwapTotal");
  const auto swap_used = subtract(swap_total, get("SwapFree"));

  // lxcfs 只可能由宿主环境决定，进程生命周期内不变，用 static 只检测一次
  static const bool virtualized = virtualizedByLxcfs();
  const KernelData::KernelDataMap labels{{"scope", "host"},
                                         {"virtualized", virtualized ? "true" : "false"}};

  const auto add = [&metrics, &labels](const char *name, double value) {
    metrics.metrics_.push_back(KernelData{MetricType::GAUGE, name, value, labels});
  };

  add("hebpf_mem_total_bytes", static_cast<double>(total));
  add("hebpf_mem_available_bytes", static_cast<double>(available));
  add("hebpf_mem_used_bytes", static_cast<double>(used));
  add("hebpf_mem_utilization_percent",
      100.0 * static_cast<double>(used) / static_cast<double>(total));
  add("hebpf_mem_free_bytes", static_cast<double>(get("MemFree")));
  add("hebpf_mem_buffers_bytes", static_cast<double>(get("Buffers")));
  add("hebpf_mem_cached_bytes", static_cast<double>(get("Cached") + get("SReclaimable")));
  add("hebpf_mem_swap_total_bytes", static_cast<double>(swap_total));
  add("hebpf_mem_swap_used_bytes", static_cast<double>(swap_used));
  add("hebpf_mem_last_collect_timestamp_seconds", static_cast<double>(std::time(nullptr)));

  // 成功时也上报一次 0，保证错误计数这条序列始终存在，便于告警
  metrics.metrics_.push_back(
      KernelData{MetricType::COUNTER, "hebpf_mem_scrape_errors_total", 0, {}});

  return metrics;
}

} // namespace collector
} // namespace hebpf
