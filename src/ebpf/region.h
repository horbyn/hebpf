#pragma once

// clang-format off
#include <memory>
#include <mutex>
#include "nlohmann/json.hpp"
#include "src/event/tx.h"
#include "src/log/logger.h"
#include "region_map.h"
// clang-format on

namespace hebpf {
namespace ebpf {

/**
 * @brief prog_array 区段分配器
 *
 * @note 事务阶段 Region：为每个 (hook, hook_id) 分配一段连续的 prog_array 索引
 * @note undo 只需释放本事务新建的区段，已有区段不受影响
 */
class Region final : public log::Loggable<log::Id::ebpf> {
public:
  explicit Region();

  bool apply(event::Tx &tx);
  void undo(event::Tx &tx);
  nlohmann::json getDebugStatus() const;

private:
  bool allocateRegion(const daemon::HookKey &hook_key, bool &created);

  mutable std::mutex mutex_;
  std::shared_ptr<RegionMap> regions_;
};

} // namespace ebpf
} // namespace hebpf
