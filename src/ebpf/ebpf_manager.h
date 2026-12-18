#pragma once

// clang-format off
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>
#include "nlohmann/json.hpp"
#include "src/daemon/hooks.h"
#include "src/ebpf/pinned_ringbuffer_map.h"
#include "src/event/tx.h"
#include "src/inotify/inotify_manager_if.h"
#include "src/io/io_if.h"
#include "src/log/logger.h"
#include "service_map.h"
// clang-format on

namespace hebpf {
namespace io {
class ExecutorIf;
} // namespace io

namespace ebpf {

/**
 * @brief eBPF 程序管理器
 *
 * @note 事务阶段 Ebpf：按 diff 加载/卸载 eBPF 程序（热更新）
 * @note undo 只需反向执行同一份 diff
 */
class EbpfManager final : public log::Loggable<log::Id::ebpf>,
                          public std::enable_shared_from_this<EbpfManager> {
public:
  explicit EbpfManager();
  ~EbpfManager();

  nlohmann::json getPrometheusStatus() const;
  nlohmann::json getDebugStatus() const;

  bool setIoContext(std::weak_ptr<io::IoIf> io_ctx);
  bool setInotifyManager(std::weak_ptr<inotify::InotifyManagerIf> inotify_manager);
  bool setPinnedMap(std::weak_ptr<RingBufferMap> pinned_map);
  bool setExecutor(std::weak_ptr<io::ExecutorIf> executor);

  bool applyEbpf(event::Tx &tx);
  void undoEbpf(event::Tx &tx);

  std::shared_ptr<ServiceMap> getServices() const;

private:
  bool applyDiff(std::vector<daemon::Diff> &diff, daemon::HookMap &result, bool rollback);
  EbpfIf *getService(const ServiceKey &hook) const;
  int loadService(const ServiceKey &hook, const daemon::ConfigEbpfPtr &config);
  bool unloadService(const ServiceKey &hook);
  bool registerServiceConfig(const ServiceKey &hook, const daemon::ConfigEbpfPtr &config);
  bool unregisterServiceConfig(const ServiceKey &hook);
  bool loadServiceConfig(const ServiceKey &hook);
  void scheduleServiceConfig(const ServiceKey &hook);

  mutable std::mutex mutex_;
  std::weak_ptr<io::IoIf> io_ctx_;
  std::weak_ptr<inotify::InotifyManagerIf> inotify_mgr_;
  std::weak_ptr<RingBufferMap> pinned_map_;
  std::weak_ptr<io::ExecutorIf> executor_;
  std::shared_ptr<ServiceMap> services_;
};

} // namespace ebpf
} // namespace hebpf
