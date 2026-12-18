// clang-format off
#include "config_watcher.h"
#include <pthread.h>
#include <sys/inotify.h>
#include <chrono>
#include <filesystem>
#include <boost/asio.hpp>
#include "src/common/assert.h"
#include "src/common/common.h"
#include "src/common/exception.h"
#include "src/inotify/inotify_manager.h"
// clang-format on

namespace hebpf {
namespace daemon {

ConfigWatcher::ConfigWatcher(std::weak_ptr<inotify::InotifyManagerIf> inotify_manager)
    : inotify_mngr_{inotify_manager} {}

ConfigWatcher::~ConfigWatcher() { clear(); }

/**
 * @brief 注册事件
 *
 * @param subscriber 订阅者对象
 */
void ConfigWatcher::attach(std::shared_ptr<subscribe::YamlSubscriberIf> subscriber) {
  std::lock_guard<std::mutex> lock{subscribers_mutex_};
  subscribers_.push_back(subscriber);
  if (!config_path_.empty()) {
    Configs current{};
    {
      std::lock_guard<std::mutex> lock2{config_mutex_};
      current = last_config_;
    }
    if (subscriber != nullptr) { // 允许将空的订阅者先加入数组
      subscriber->update(current);
    }
  }
}

/**
 * @brief 取消注册事件
 *
 * @param subscriber 订阅者对象
 */
void ConfigWatcher::detach(std::shared_ptr<subscribe::YamlSubscriberIf> subscriber) {
  std::lock_guard<std::mutex> lock{subscribers_mutex_};
  subscribers_.erase(
      std::remove_if(subscribers_.begin(), subscribers_.end(),
                     [&subscriber](const std::weak_ptr<subscribe::SubscriberIf> &weak_ptr) {
                       if (weak_ptr.expired()) {
                         return true;
                       }
                       auto shared_ptr = weak_ptr.lock();
                       return shared_ptr == subscriber;
                     }),
      subscribers_.end());
}

/**
 * @brief 通知订阅者事件发生
 *
 */
void ConfigWatcher::notify() {
  std::vector<std::shared_ptr<subscribe::YamlSubscriberIf>> active{};
  {
    std::lock_guard<std::mutex> lock{subscribers_mutex_};
    for (auto &weak_ptr : subscribers_) {
      if (auto shared_ptr = weak_ptr.lock()) {
        active.push_back(shared_ptr);
      }
    }
  }
  Configs current{};
  {
    std::lock_guard<std::mutex> lock{config_mutex_};
    current = last_config_;
  }
  for (auto &subscriber : active) {
    subscriber->update(current);
  }
}

/**
 * @brief 注册配置文件变化事件
 *
 * @param config 配置文件路径
 */
void ConfigWatcher::startWatching(std::string_view config) {

  if (config_path_ == config) {
    return;
  }
  config_path_ = std::string{config};

  auto inotify_mngr = inotify_mngr_.lock();
  if (!inotify_mngr) {
    throw EXCEPT("Inotify is invalid");
  }

  auto self = weak_from_this();
  if (!inotify_mngr->watchConfig(
          config_path_, inotify::InotifyCb{
                            FUNCTION_LINE, [self](std::string_view name, uint32_t mask) {
                              auto watcher = self.lock();
                              if (watcher == nullptr) {
                                return; // 管理器已析构，回调作废
                              }
                              // 配置路径可能写法不同（相对/绝对、带 ./ 前缀），归一化后再比较
                              if (std::filesystem::path{name}.lexically_normal() ==
                                  std::filesystem::path{watcher->config_path_}.lexically_normal()) {
                                GLOBAL_LOG(trace, "Config file {} changed, mask is {:#x}", name,
                                           mask);
                                watcher->scheduleLoad();
                              }
                            }})) {
    throw EXCEPT("Inotify add watch failed");
  }
  LOG(info, "Inotify watch {}", config_path_);

  // 初始加载配置：启动阶段失败必须让进程退出，不能带着空配置继续跑
  if (!loadConfig()) {
    throw EXCEPT("Failed to load the initial configuration");
  }
}

/**
 * @brief 设置执行器
 *
 * @param executor 执行器
 */
void ConfigWatcher::setExecutor(std::shared_ptr<io::ExecutorIf> executor) {
  executor_ = std::move(executor);
}

/**
 * @brief 把 "读取并解析配置文件" 投递到 executor
 *
 * @note inotify 回调跑在 reactor 线程上，必须立刻返回，不能在这里做文件 IO
 */
void ConfigWatcher::scheduleLoad() {
  auto executor = executor_.lock();
  auto self = weak_from_this();
  if (executor == nullptr || self.expired()) {
    loadConfig();
    return;
  }

  executor->post(io::TaskCb{FUNCTION_LINE, [self] {
                              auto watcher = self.lock();
                              if (watcher == nullptr) {
                                return; // 管理器已析构，任务作废
                              }
                              watcher->loadConfig();
                            }});
}

/**
 * @brief 根据配置文件构造配置对象
 *
 * @return true 加载成功
 * @return false 加载失败
 */
bool ConfigWatcher::loadConfig() {
  try {
    Configs cfg = Configs::loadFromConfig(config_path_);
    bool changed = false;
    {
      std::lock_guard<std::mutex> lock{config_mutex_};
      if (cfg != last_config_) {
        last_config_ = std::move(cfg);
        changed = true;
      }
    }
    if (changed) {
      notify();
    }
    return true;
  } catch (const std::exception &exc) {
    GLOBAL_LOG(error, "Failed to load config {}: {}", config_path_, exc.what());
    return false;
  }
}

/**
 * @brief 清理资源
 *
 */
void ConfigWatcher::clear() {
  if (config_path_.empty()) {
    return;
  }

  try {
    std::shared_ptr<inotify::InotifyManagerIf> inotify_mngr{};
    {
      std::lock_guard<std::mutex> lock{config_mutex_};
      inotify_mngr = inotify_mngr_.lock();
      if (!inotify_mngr) {
        return;
      }
    }

    inotify_mngr->goodbyeConfig(config_path_);
  } catch (const except::Exception &exc) {
    GLOBAL_LOG(error, "Failed to clear config {} on Inotify\nStackframe: {}", exc.what(),
               exc.stackFrame());
  } catch (const std::exception &exc) {
    GLOBAL_LOG(error, "Failed to clear config {} on Inotify", exc.what());
  }
}

} // namespace daemon
} // namespace hebpf
