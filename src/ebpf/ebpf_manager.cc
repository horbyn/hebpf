// clang-format off
#include "ebpf_manager.h"
#include <algorithm>
#include <fstream>
#include <string_view>
#include <unordered_set>
#include "src/common/assert.h"
#include "src/common/enum_name.hpp"
#include "src/common/exception.h"
#include "src/io/executor.h"
#include "src/services/scheduler/scheduler_sched_switch.h"
#include "src/services/scheduler/scheduler_block.h"
#include "src/services/scheduler/scheduler_tc.h"
#include "src/services/scheduler/scheduler_xdp.h"
#include "nlohmann/json.hpp"
#include "src/common/common.h"
// clang-format on

namespace hebpf {
namespace ebpf {

namespace {

/**
 * @brief 本轮对某个 diff 项实际要执行的操作
 * @note 回滚就是把 ADD / REMOVE 对调；先算出 op，后面所有分支只按 op 走，
 *       不再在每个 case 里各写一遍 if (rollback)
 */
enum class ServiceOp { Load, Unload };

constexpr ServiceOp operationOf(daemon::DiffType type, bool rollback) noexcept {
  return (type == daemon::DiffType::ADD) != rollback ? ServiceOp::Load : ServiceOp::Unload;
}

} // namespace

EbpfManager::EbpfManager() : services_{std::make_shared<ServiceMap>()} {}

EbpfManager::~EbpfManager() {
  if (services_ == nullptr) {
    return;
  }

  std::vector<ServiceKey> keys{};
  keys.reserve(services_->size());
  for (const auto &kv : *services_) {
    keys.push_back(kv.first);
  }

  for (const auto &key : keys) {
    unloadService(key);
  }
}

/**
 * @brief 获取所有 eBPF 程序的内核态数据
 *
 * @return nlohmann::json 所有程序的内核态数据
 */
nlohmann::json EbpfManager::getPrometheusStatus() const {
  std::lock_guard<std::mutex> lock{mutex_};

  auto result = nlohmann::json::array();
  for (const auto &[_, handle] : *services_) {
    if (handle.instance != nullptr) {
      result.emplace_back(handle.instance->getPrometheusStatus());
    }
  }

  return result;
}

/**
 * @brief 更新调试接口配置
 *
 * @param out 配置文件
 */
nlohmann::json EbpfManager::getDebugStatus() const {
  std::lock_guard<std::mutex> lock{mutex_};
  return *services_;
}

/**
 * @brief 设置 io 模块
 *
 * @param io_ctx io 对象
 * @return true 设置成功
 * @return false 设置失败
 */
bool EbpfManager::setIoContext(std::weak_ptr<io::IoIf> io_ctx) {
  io_ctx_ = io_ctx;
  return static_cast<bool>(io_ctx_.lock() != nullptr);
}

/**
 * @brief 设置 inotify 管理器
 *
 * @param inotify_manager 管理器对象
 * @return true 设置成功
 * @return false 设置失败
 */
bool EbpfManager::setInotifyManager(std::weak_ptr<inotify::InotifyManagerIf> inotify_manager) {
  inotify_mgr_ = inotify_manager;
  return static_cast<bool>(inotify_mgr_.lock());
}

/**
 * @brief 设置 pinned map 管理器
 *
 * @param pinned_map 管理器
 * @return true 成功
 * @return false 失败
 */
bool EbpfManager::setPinnedMap(std::weak_ptr<RingBufferMap> pinned_map) {
  pinned_map_ = pinned_map;
  return static_cast<bool>(pinned_map_.lock());
}

/**
 * @brief 设置串行执行器
 *
 * @param executor 执行器
 * @return true 设置成功
 * @return false 设置失败
 */
bool EbpfManager::setExecutor(std::weak_ptr<io::ExecutorIf> executor) {
  executor_ = executor;
  return static_cast<bool>(executor_.lock());
}

/**
 * @brief 事务阶段 Ebpf：按 diff 加载/卸载 eBPF 程序
 * @note 失败时 applyDiff() 已把失败项从 diff 中剔除，undoEbpf() 只需回退成功项
 *
 * @param tx 事务（引用）
 * @return true 全部成功；false 存在失败项
 */
bool EbpfManager::applyEbpf(event::Tx &tx) {
  ASSERT(tx.map != nullptr);
  ASSERT(tx.diff != nullptr);

  if (!applyDiff(*tx.diff, *tx.map, false)) {
    tx.reason = "failed to apply eBPF program diff";
    LOG(error, "{}", tx.reason);
    return false;
  }

  return true;
}

/**
 * @brief 撤销事务阶段 Ebpf
 * @note 反向执行同一份 diff：已加载的卸载、已卸载的重新加载
 *
 * @param tx 事务
 */
void EbpfManager::undoEbpf(event::Tx &tx) {
  if (tx.map == nullptr || tx.diff == nullptr) {
    return;
  }

  applyDiff(*tx.diff, *tx.map, true);
  LOG(warn, "Rolled back eBPF programs of revision {}", tx.revision);
}

/**
 * @brief 获取服务表
 *
 * @return std::shared_ptr<ServiceMap> 服务表
 */
std::shared_ptr<ServiceMap> EbpfManager::getServices() const { return services_; }

/**
 * @brief 增量加载卸载 eBPF 程序
 *
 * @param diff 增量配置（原地摘除未生效的项）
 * @param result 结果集（原地摘除未生效的项）
 * @param rollback 是否回退（true 回退，false 非回退）
 *
 * @return true 所有项都成功；false 存在失败项
 */
bool EbpfManager::applyDiff(std::vector<daemon::Diff> &diff, daemon::HookMap &result,
                            bool rollback) {
  std::unordered_set<daemon::HookKey, daemon::HookKeyHash> blocked_hooks{};

  // 会调用不加锁的成员函数，调用方必须持有 mutex_
  auto applyService = [this, &blocked_hooks](ServiceOp op, const ServiceKey &key,
                                             const daemon::ConfigEbpfPtr &config) {
    if (op == ServiceOp::Unload) {
      return unloadService(key);
    }

    if (blocked_hooks.find(key.hook) != blocked_hooks.end()) {
      return false;
    }

    // existed_before 为 true 表示之前已经存在，后面加载失败时需要回滚
    bool existed_before = services_->find(key) != services_->end();
    if (loadService(key, config) == FD_INVALID) {
      if (daemon::ConfigEbpf::isScheduler(key.name)) {
        blocked_hooks.insert(key.hook);
      }

      if (!existed_before && services_->find(key) != services_->end()) {
        try {
          unloadService(key);
        } catch (const std::exception &exc) {
          LOG(error, "Failed to clean up partially loaded service {}: {}", key.name, exc.what());
        }
      }
      return false;
    } // end if()
    return true;
  }; // end lambda

  auto discardFromResult = [&result](const daemon::HookKey &hook, const std::string &name) {
    auto map_iter = result.find(hook);
    if (map_iter == result.end()) {
      return;
    }

    auto &progs = map_iter->second;
    auto prog_iter =
        std::find_if(progs.begin(), progs.end(), [&name](const daemon::ConfigEbpfPtr &prog) {
          return prog->getName() == name;
        });
    if (prog_iter != progs.end()) {
      progs.erase(prog_iter);
    }
    if (progs.empty()) {
      result.erase(map_iter);
    }
  }; // end lambda

  bool any_failed = false;
  for (auto iter = diff.begin(); iter != diff.end();) {
    const auto &elem = *iter;
    const auto name = elem.getConfig()->getName();
    const auto hook = elem.getHook();
    const auto type = elem.getType();
    if (type == daemon::DiffType::KEEP) {
      ++iter;
      continue;
    }

    const ServiceKey key{hook, name};
    const auto op = operationOf(type, rollback);

    bool ok = false;
    {
      std::lock_guard<std::mutex> lock{mutex_};
      ok = applyService(op, key, elem.getConfig()); // 按需加载或卸载
    }

    if (!ok) {
      any_failed = true;
      if (rollback) {
        LOG(warn, "Rollback failed to {} service: {}", enumName(op), name);
      } else {
        LOG(error, "Failed to {} service: {}", enumName(op), name);
      }
    }

    if (!ok || (rollback && type == daemon::DiffType::ADD)) {
      discardFromResult(hook, name);
      iter = diff.erase(iter);
    } else {
      ++iter;
    }
  } // end for()

  return !any_failed;
}

/**
 * @brief 获取 eBPF 程序实例（不加锁）
 *
 * @param hook 键
 * @return EbpfIf* 对象
 */
EbpfIf *EbpfManager::getService(const ServiceKey &hook) const {
  if (services_ == nullptr) {
    return nullptr;
  }

  auto it = services_->find(hook);
  if (it == services_->end()) {
    return nullptr;
  }
  return it->second.instance.get();
}

/**
 * @brief 加载 eBPF 程序（不加锁）
 *
 * @param config 配置对象
 * @return int 运行时 eBPF 程序 fd，出错返回 FD_INVALID
 */
int EbpfManager::loadService(const ServiceKey &hook, const daemon::ConfigEbpfPtr &config) {
  ASSERT(services_ != nullptr);
  ASSERT(hook.hook.hook != daemon::HookType::UNKNOWN);
  ASSERT(config != nullptr);

  int running_fd = FD_INVALID;
  try {
    auto conf_name = config->getName();
    bool is_scheduler = daemon::ConfigEbpf::isScheduler(conf_name);
    std::unique_ptr<void, DlCloser> handle{};
    std::unique_ptr<hebpf::ebpf::EbpfIf> temp_instance{};

    if (is_scheduler) {
      using namespace services::scheduler;
      switch (hook.hook.hook) {
      case daemon::HookType::Sched_Switch:
      case daemon::HookType::Sched_Wakeup:
      case daemon::HookType::Sched_Wakeup_New:
        temp_instance = std::make_unique<SchedulerSchedSwitch>();
        break;
      case daemon::HookType::TC:
        temp_instance = std::make_unique<SchedulerTc>();
        break;
      case daemon::HookType::Block_Bio_Queue:
      case daemon::HookType::Block_Io_Start:
      case daemon::HookType::Block_Rq_Complete:
      case daemon::HookType::Block_Rq_Issue:
        temp_instance = std::make_unique<SchedulerBlock>();
        break;
      case daemon::HookType::XDP_Generic:
        temp_instance = std::make_unique<SchedulerXdp>();
        break;
      default:
        LOG(error, "unknown hook type: {}", enumName(hook.hook.hook));
        break;
      } // end switch-case
    } else {
      auto so_path = config->getLib();
      handle = std::unique_ptr<void, DlCloser>(dlopen(so_path.c_str(), RTLD_LAZY | RTLD_LOCAL));
      if (handle == nullptr) {
        LOG(error, "dlopen() failed: {}", dlerror());
        return FD_INVALID;
      }

      auto create_fn =
          reinterpret_cast<CreateServiceFn>(dlsym(handle.get(), SERVICE_CREATE.data()));
      if (create_fn == nullptr) {
        LOG(error, "Failed to get factory symbols from {}", so_path);
        return FD_INVALID;
      }

      temp_instance = create_fn();
    } // end if-else(scheduler)

    if (temp_instance == nullptr) {
      LOG(error, "Cannot get the eBPF object of configutation {}", conf_name);
      return FD_INVALID;
    }

    // TODO: 程序名称可以从动态库中获取，与配置名称区别开
    auto service_name = temp_instance->getName();

    temp_instance->setHook(hook.hook.hook);
    if (!temp_instance->start(io_ctx_)) {
      LOG(error, "Failed to start eBPF service: {}", service_name);
      return FD_INVALID;
    }

    auto queue = temp_instance->getQueue();
    if (queue != nullptr) {
      auto pinned = pinned_map_.lock(); // 当前逻辑保证不会并发访问 pinned_map_，因此不加锁
      if (pinned != nullptr) {
        pinned->registerQueue(queue);
      } else {
        LOG(warn, "Pinned map manager was stopped which will miss kernel data");
      } // end if(pinned map)
    } // end if(queue)

    running_fd = temp_instance->getRunningFd(hook.hook.hook);
    if (services_->find(hook) != services_->end()) {
      LOG(warn, "Service already loaded: {}", service_name);
      return running_fd;
    }

    (*services_)[hook] = ServiceHandle{std::move(handle), std::move(temp_instance), config};

    if (!registerServiceConfig(hook, config)) {
      LOG(warn, "Cannot load configuration of service \"{}\", but not impact the service running",
          service_name);
      return running_fd;
    }
    LOG(info, "Service \"{}\" in {} loaded", service_name, enumName(hook.hook.hook));
  } catch (const except::Exception &exc) {
    LOG(error, "Failed to load eBPF service: {}", exc.what());
  }

  return running_fd;
}

/**
 * @brief 卸载 eBPF 程序（不加锁）
 *
 * @param hook 键
 * @return true 卸载成功
 * @return false 卸载失败
 */
bool EbpfManager::unloadService(const ServiceKey &hook) {
  ASSERT(services_ != nullptr);
  ASSERT(hook.hook.hook != daemon::HookType::UNKNOWN);

  try {
    auto iter = services_->find(hook);
    if (iter == services_->end()) {
      LOG(error, "Cannot find the configuration \"{}\"", hook.name);
      return false;
    }

    const auto &config_ro = iter->second.config;
    if (!config_ro->getConfig().empty()) {
      // 配置存在时从 inotify 中取消注册
      unregisterServiceConfig(hook);
    }

    auto conf_name = config_ro->getName();
    auto &serv = iter->second;
    std::string serv_name{"UNKNOWN"};
    if (serv.instance != nullptr) {
      serv_name = serv.instance->getName();

      auto queue = serv.instance->getQueue();
      if (queue != nullptr) {
        auto pinned = pinned_map_.lock();
        if (pinned == nullptr) {
          LOG(error, "Pinned map was dropped which will still emit kernel data");
          return false;
        }

        pinned->unregisterQueue(queue->getType());
      } // end if(queue)

      serv.instance->stop();
      serv.instance.reset();
    }

    if (serv.handle != nullptr) {
      serv.handle.reset();
    }
    services_->erase(iter);

    LOG(info, "Service \"{}\" unloaded", serv_name);
  } catch (const except::Exception &exc) {
    LOG(error, "Failed to unregister service \"{}\": {}", hook.name, exc.what());
    return false;
  }

  return true;
}

/**
 * @brief 将 eBPF 配置注册到 Inotify（不加锁）
 * @note 没有给出配置路径将什么都不做
 *
 * @param hook 键
 * @param config 配置对象
 * @return true 成功
 * @return false 失败
 */
bool EbpfManager::registerServiceConfig(const ServiceKey &hook,
                                        const daemon::ConfigEbpfPtr &config) {
  ASSERT(services_ != nullptr);
  ASSERT(hook.hook.hook != daemon::HookType::UNKNOWN);
  ASSERT(config != nullptr);

  auto name = config->getName();
  auto is_scheduler = daemon::ConfigEbpf::isScheduler(name);
  auto config_path = config->getConfig();
  if (!is_scheduler && config_path.empty()) {
    // 只有 scheduler 可以不带配置
    LOG(warn, "Configuration \"{}\" has no config path", name);
    return true;
  }

  auto inotify_mngr = inotify_mgr_.lock();
  if (inotify_mngr == nullptr) {
    LOG(error, "Inotify is invalid");
    return false;
  }

  if (!is_scheduler) {
    auto self = weak_from_this();
    inotify::InotifyCb on_change{FUNCTION_LINE, [self, hook](std::string_view path, uint32_t mask) {
                                   auto manager = self.lock();
                                   if (manager == nullptr) {
                                     return; // 管理器已析构，回调作废
                                   }
                                   GLOBAL_LOG(trace, "Config file {} changed, mask is {:#x}", path,
                                              mask);
                                   manager->scheduleServiceConfig(hook);
                                 }};

    if (!inotify_mngr->watchConfig(config_path, std::move(on_change))) {
      LOG(error, "Inotify add watch failed");
      return false;
    }
  }
  loadServiceConfig(hook); // 初始化

  auto iter = services_->find(hook);
  if (iter == services_->end()) {
    LOG(error, "Configuration \"{}\" not found, MUST BE load service first", name);
    return false;
  }
  iter->second.config->setConfig(config_path);

  if (!is_scheduler) {
    LOG(info, "Inotify watch {}", config_path);
  }
  return true;
}

/**
 * @brief 取消注册 eBPF 配置（不加锁）
 *
 * @param hook 键
 * @return true 成功
 * @return false 失败
 */
bool EbpfManager::unregisterServiceConfig(const ServiceKey &hook) {
  ASSERT(services_ != nullptr);
  ASSERT(hook.hook.hook != daemon::HookType::UNKNOWN);

  auto iter = services_->find(hook);
  if (iter == services_->end()) {
    LOG(error, "Configuration \"{}\" not found, MUST BE load service first",
        iter->second.config->getName());
    return false;
  }

  auto config_path = iter->second.config->getConfig();
  if (config_path.empty()) {
    return false;
  }

  auto inotify_mngr = inotify_mgr_.lock();
  if (inotify_mngr == nullptr) {
    LOG(error, "Inotify is invalid");
    return false;
  }

  if (!inotify_mngr->goodbyeConfig(config_path)) {
    return false;
  }

  auto serv_name = iter->second.instance->getName();
  iter->second.config->setConfig(""); // 删除配置路径

  LOG(info, "Inotify remove the watching \"{}\" for service \"{}\"", config_path, serv_name);
  return true;
}

/**
 * @brief 加载 eBPF 程序配置（不加锁）
 *
 * @param hook 键
 * @return true 成功
 * @return false 失败
 */
bool EbpfManager::loadServiceConfig(const ServiceKey &hook) {
  ASSERT(services_ != nullptr);
  ASSERT(hook.hook.hook != daemon::HookType::UNKNOWN);

  auto iter = services_->find(hook);
  if (iter == services_->end()) {
    LOG(error, "Service \"{}\" not found, MUST BE load service first",
        iter->second.config->getName());
    return false;
  }

  const auto &config_ro = iter->second.config;
  auto conf_path = config_ro->getConfig();
  auto *service = getService(hook);
  if (service == nullptr) {
    unregisterServiceConfig(hook);
    return true;
  }

  auto name = config_ro->getName();
  if (name.empty()) {
    throw EXCEPT("Bug: Could not get name of service");
  }

  nlohmann::json json{};
  if (daemon::ConfigEbpf::isScheduler(name)) {
    // scheduler 配置是内置的
    json = hook.hook;
  } else {
    // 其他程序是显式给出的
    try {
      std::ifstream file{conf_path};
      file >> json;
    } catch (const std::exception &e) {
      LOG(error, "Failed to parse config \"{}\" for service \"{}\": {}", conf_path, name, e.what());
    }
  }

  if (!service->onConfigUpdate(json)) {
    LOG(error, "Failed to update config \"{}\" for service \"{}\"", conf_path, name);
    return false;
  }
  LOG(info, "Config \"{}\" updated for service \"{}\"", conf_path, name);
  return true;
}

/**
 * @brief 把服务配置的重新加载投递到执行器
 *
 * @param hook 键
 */
void EbpfManager::scheduleServiceConfig(const ServiceKey &hook) {
  auto executor = executor_.lock();
  auto self = weak_from_this();
  if (executor == nullptr || self.expired()) {
    // 没有执行器（单元测试或初始化早期）时退化为同步执行
    loadServiceConfig(hook);
    return;
  }

  executor->post(io::TaskCb{FUNCTION_LINE, [self, hook] {
                              auto manager = self.lock();
                              if (manager == nullptr) {
                                return; // 管理器已析构，任务作废
                              }

                              try {
                                manager->loadServiceConfig(hook);
                              } catch (const std::exception &exc) {
                                GLOBAL_LOG(error,
                                           "Reloading configuration of service \"{}\" "
                                           "failed: {}",
                                           hook.name, exc.what());
                              }
                            }});
}

} // namespace ebpf
} // namespace hebpf
