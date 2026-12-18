#pragma once

// clang-format off
#include <memory>
#include <mutex>
#include <string_view>
#include "nlohmann/json.hpp"
#include "src/event/tx.h"
#include "src/log/logger.h"
#include "pinned_hash.h"
#include "pinned_prog_array.h"
#include "region.h"
// clang-format on

namespace hebpf {
namespace ebpf {

constexpr std::string_view JKEY_KERN_HASH{"hash"};
constexpr std::string_view JKEY_KERN_PRGOARR{"program_array"};

/**
 * @brief pinned map 管理器
 *
 * @note 事务阶段 Hash：写入 id -> index 哈希表
 * @note 事务阶段 ProgArray：填充尾调用程序数组
 */
class PinnedMapManager final : public log::Loggable<log::Id::ebpf> {
public:
  explicit PinnedMapManager();

  bool applyHash(event::Tx &tx);
  bool applyProgArray(event::Tx &tx);
  void undoHash();
  void commitHash();

  nlohmann::json getDebugStatus() const;

private:
  int getStartIndex(const RegionMap &region, const daemon::HookKey &hook_key) const;

  mutable std::mutex mutex_;
  std::unique_ptr<PinnedHash> pinned_hash_;
  std::unique_ptr<PinnedProgArray> pinned_prog_array_;
};

} // namespace ebpf
} // namespace hebpf
