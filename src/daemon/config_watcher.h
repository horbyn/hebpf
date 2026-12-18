#pragma once

// clang-format off
#include <string>
#include <string_view>
#include "config_watcher_if.h"
#include "src/inotify/inotify_manager_if.h"
#include "src/io/executor.h"
#include "src/io/io_if.h"
#include "src/log/logger.h"
#include "src/signal/signal_if.h"
#include "src/subscribe/yaml_publisher_if.h"
// clang-format on

namespace hebpf {
namespace daemon {

class ConfigWatcher : public ConfigWatcherIf,
                      public subscribe::YamlPublisherIf,
                      public log::Loggable<log::Id::daemon>,
                      public std::enable_shared_from_this<ConfigWatcher> {
public:
  explicit ConfigWatcher(std::weak_ptr<inotify::InotifyManagerIf> inotify_manager);
  ~ConfigWatcher();

  void attach(std::shared_ptr<subscribe::YamlSubscriberIf> subscriber) override;
  void detach(std::shared_ptr<subscribe::YamlSubscriberIf> subscriber) override;
  void notify() override;

  void startWatching(std::string_view config);
  void setExecutor(std::shared_ptr<io::ExecutorIf> executor);

private:
  void scheduleLoad();
  bool loadConfig();
  void clear();

  std::string config_path_;
  Configs last_config_;
  std::mutex config_mutex_;

  std::vector<std::weak_ptr<subscribe::YamlSubscriberIf>> subscribers_;
  std::mutex subscribers_mutex_;

  std::weak_ptr<inotify::InotifyManagerIf> inotify_mngr_;
  std::weak_ptr<io::ExecutorIf> executor_;
};

} // namespace daemon
} // namespace hebpf
