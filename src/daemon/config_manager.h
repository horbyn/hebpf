#pragma once

// clang-format off
#include <memory>
#include <mutex>
#include <vector>
#include "src/event/tx.h"
#include "src/log/logger.h"
// clang-format on

namespace hebpf {
namespace daemon {

/**
 * @brief 配置管理器
 *
 * @note 负责把配置文件对象转换为共享的 HookMap / Diff，并在事务提交时缓存
 */
class ConfigManager final : public log::Loggable<log::Id::daemon> {
public:
  explicit ConfigManager();
  ~ConfigManager();

  std::shared_ptr<HookMap> computeDiff(const Configs::EbpfMap &new_configs,
                                       const std::shared_ptr<std::vector<Diff>> &results);
  void onCommit(const event::Tx &tx);
  std::shared_ptr<HookMap> getCommittedMap() const;
  nlohmann::json getDebugStatus() const;

private:
  void cacheCurrent(const HookMap &hook_map);
  std::shared_ptr<HookMap> translate(const Configs::EbpfMap &new_configs);
  ConfigEbpfPtr makeSchedulerEbpf(HookKey hook_key);

  mutable std::mutex mutex_;
  HookMap maps_;
};

} // namespace daemon
} // namespace hebpf
