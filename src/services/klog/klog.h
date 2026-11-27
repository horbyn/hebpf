#pragma once

// clang-format off
#include <atomic>
#include <memory>
#include <mutex>
#include "src/data/queue_if.h"
#include "src/io/io_if.h"
#include "src/log/logger.h"
#include "src/loki/loki_client_if.h"
#include "src/services/klog/klog.bpf.h"
#include "src/subscribe/yaml_subscriber_if.h"
#include "src/thread/thread_if.h"
// clang-format on

namespace hebpf {
namespace services {
namespace klog {

class Klog final : public log::Loggable<log::Id::kernelog>, public subscribe::YamlSubscriberIf {
public:
  explicit Klog(std::weak_ptr<io::IoIf> io_ctx, std::weak_ptr<QueueIf<struct log_event>> queue);
  ~Klog();

  void update(const daemon::Configs &config) override;

  bool start();
  void stop();

private:
  void run();
  bool handle(const struct log_event &event);

  std::atomic<bool> running_{false};
  std::mutex mutex_{};
  std::weak_ptr<io::IoIf> ioctx_;
  std::weak_ptr<QueueIf<struct log_event>> queue_{}; // 由外部维护
  std::unique_ptr<thread::ThreadIf> thread_{};
  std::shared_ptr<loki::LokiClientIf> loki_client_{};
};

} // namespace klog
} // namespace services
} // namespace hebpf
