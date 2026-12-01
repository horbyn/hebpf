#pragma once

// clang-format off
#include <cstdint>
#include <string>
#include <unordered_map>
#include "src/data/metrics.h"
// clang-format on

namespace hebpf {
namespace collector {

/**
 * @brief 宿主机内存利用率采集器
 *
 * @note 纯用户态实现：直接读取 /proc/meminfo，不依赖 eBPF
 */
class HostMeminfo final {
public:
  HostMeminfo() = default;

  Metrics collect() const;
  static bool virtualizedByLxcfs();

private:
  static std::unordered_map<std::string, std::uint64_t> readMeminfo();
};

} // namespace collector
} // namespace hebpf
