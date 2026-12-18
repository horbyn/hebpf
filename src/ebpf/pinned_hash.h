#pragma once

// clang-format off
#include <vector>
#include "pinned_map_if.h"
#include "src/daemon/hooks.h"
// clang-format on

namespace hebpf {
namespace ebpf {

/**
 * @brief pinned 哈希表：记录尾调用的 (hook, hook_id, prog_id) -> prog_array 索引
 *
 */
class PinnedHash final : public PinnedMapBase {
public:
  PinnedHash() = default;
  PinnedHash(const PinnedHash &other);
  PinnedHash &operator=(const PinnedHash &other);

  bool init() override;
  nlohmann::json getDebugStatus() override;

  bool updateMapElem(const daemon::HookKey &hook_key, int start_index,
                     const daemon::ProgList &progs);
  bool cleanMap(daemon::HookKey hook_key);

  void beginTx();
  bool rollbackTx();
  void commitTx();

private:
  bpf_map_type getMapType() const override;
  size_t getKeySize() const override;
  size_t getValueSize() const override;

  /**
   * @brief 一次写入的撤销记录
   */
  struct UndoEntry {
    __u64 key;    // 内核 map 的 key
    __u32 value;  // 写入前的值（existed 为 false 时无意义）
    bool existed; // 写入前该 key 是否存在
  };

  daemon::HookMap cached_;
  std::vector<UndoEntry> undo_{};
  daemon::HookMap cached_before_{};
};

} // namespace ebpf
} // namespace hebpf
