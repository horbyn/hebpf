#pragma once

// clang-format off
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include "nlohmann/json.hpp"
#include "src/event/event_bus_if.hpp"
#include "src/event/tx.h"
#include "src/io/executor.h"
#include "src/log/logger.h"
// clang-format on

namespace hebpf {
namespace ebpf {
class Region;
class EbpfManager;
class PinnedMapManager;
} // namespace ebpf

namespace daemon {

class ConfigManager;

constexpr int SHUTDOWN_TIMEOUT_SEC{5};

/**
 * @brief 配置下发流水线
 *
 * @note 一次配置更新 = 一个 saga 事务，五个阶段顺序执行：
 *       Region -> Hash -> Ebpf -> ProgArray -> Commit
 *
 * @note 整个 pipeline 跑在独立的 executor(strand) 上
 */
class ConfigPipeline final : public log::Loggable<log::Id::daemon>,
                             public std::enable_shared_from_this<ConfigPipeline> {
public:
  ConfigPipeline(std::shared_ptr<io::ExecutorIf> executor, std::weak_ptr<event::EventBusIf> bus);
  ~ConfigPipeline();

  ConfigPipeline(const ConfigPipeline &) = delete;
  ConfigPipeline &operator=(const ConfigPipeline &) = delete;

  void bind(std::weak_ptr<ebpf::Region> region, std::weak_ptr<ebpf::PinnedMapManager> pinned,
            std::weak_ptr<ebpf::EbpfManager> ebpf, std::weak_ptr<ConfigManager> conf);

  void submit(Configs configs);
  void stop();

  nlohmann::json getDebugStatus() const;

private:
  void enqueue(Configs configs);
  void startNext();
  void step();
  void requeue();
  void advance();
  void rollback();
  void finish();
  void restoreProgArray();
  void notify(event::PipelinePhase phase, event::Stage stage, const std::string &detail);

  bool runRegion();
  bool runHash();
  bool runEbpf();
  bool runProgArray();
  bool runCommit();

  std::weak_ptr<io::ExecutorIf> executor_;
  std::weak_ptr<event::EventBusIf> bus_;

  std::weak_ptr<ebpf::Region> region_{};
  std::weak_ptr<ebpf::PinnedMapManager> pinned_{};
  std::weak_ptr<ebpf::EbpfManager> ebpf_{};
  std::weak_ptr<ConfigManager> conf_{};

  std::optional<Configs> pending_{}; // latest-wins 槽位，容量恒为 1
  std::uint64_t pending_rev_{0};
  std::uint64_t committed_rev_{0};
  std::uint64_t rev_counter_{0};
  bool busy_{false};
  bool prog_array_touched_{false};
  std::atomic<bool> closed_{false};
  std::shared_ptr<event::Tx> tx_{};

  mutable std::mutex status_mutex_;
  nlohmann::json last_status_{nlohmann::json::object()};
};

} // namespace daemon
} // namespace hebpf
