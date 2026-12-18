// clang-format off
#include "daemon.h"
#include <pthread.h>
#include <algorithm>
#include <unordered_set>
#include "src/common/assert.h"
#include "src/common/common.h"
#include "src/common/exception.h"
#include "src/data/metrics.h"
#include "src/thread/thread.h"
#include "daemon_json.h"
// clang-format on

namespace hebpf {
namespace daemon {

Daemon::Daemon(std::shared_ptr<ConfigManager> conf_mngr, std::shared_ptr<ebpf::Region> region,
               std::shared_ptr<ebpf::EbpfManager> ebpf_mngr,
               std::shared_ptr<ebpf::PinnedMapManager> pinned_mngr,
               std::shared_ptr<io::ExecutorIf> executor, std::weak_ptr<event::EventBusIf> event_bus)
    : running_{false}, conf_mngr_{std::move(conf_mngr)}, region_{std::move(region)},
      ebpf_mngr_{std::move(ebpf_mngr)}, pinned_mngr_{std::move(pinned_mngr)},
      meminfo_{std::make_unique<collector::HostMeminfo>()},
      pipeline_{std::make_shared<ConfigPipeline>(executor, event_bus)} {
  ASSERT(pipeline_ != nullptr);
  pipeline_->bind(region_, pinned_mngr_, ebpf_mngr_, conf_mngr_);

  // 服务配置文件的变更要离开 reactor 线程，并与配置流水线共用同一个 executor
  if (ebpf_mngr_ != nullptr) {
    ebpf_mngr_->setExecutor(executor);
  }
}

Daemon::~Daemon() {
  // 流水线引用了 conf_mngr_/region_/ebpf_mngr_/pinned_mngr_，必须先释放
  pipeline_.reset();
}

/**
 * @brief 运行 deamon
 *
 */
void Daemon::run() {
  if (running_.load()) {
    return;
  }

  running_.store(true);

  {
    std::lock_guard<std::mutex> lock{queue_mutex_};
    if (status_queue_ != nullptr) {
      producer_thread_ = std::make_unique<thread::Thread>();
      producer_thread_->setName(NAME_DAEMON_PROD);
      producer_thread_->start(std::bind(&Daemon::produceLoop, this));
      LOG(info, "Daemon productor started");
    }
  }
}

/**
 * @brief 停止 daemon
 *
 */
void Daemon::stop() {
  // 先等处理中的配置事务回滚完毕，保证内核态与用户态一致
  if (pipeline_ != nullptr) {
    pipeline_->stop();
  }

  if (!running_.load()) {
    return;
  }

  running_.store(false);

  std::unique_ptr<thread::ThreadIf> producer{};
  {
    std::lock_guard<std::mutex> lock{queue_mutex_};
    producer = std::move(producer_thread_);
  }

  if (producer != nullptr && producer->joinable()) {
    producer->join();
    LOG(info, "Daemon productor stopped");
  }

  {
    std::lock_guard<std::mutex> lock{queue_mutex_};
    if (status_queue_ != nullptr) {
      status_queue_->stop();
      status_queue_.reset();
    }
  }
}

/**
 * @brief 更新调试接口配置
 *
 * @param out 配置文件
 */
void Daemon::update(nlohmann::json &out) {
  DaemonJson obj{};
  obj.setRunning(running_.load());

  {
    std::lock_guard<std::mutex> lock{queue_mutex_};
    if (status_queue_ != nullptr) {
      obj.setQueueEmpty(status_queue_->empty());
      obj.setQueueFull(status_queue_->full());
    }

    if (conf_mngr_ != nullptr) {
      obj.setConfigurations(conf_mngr_->getDebugStatus());
    }
    if (region_ != nullptr) {
      obj.setRegions(region_->getDebugStatus());
    }
    if (ebpf_mngr_ != nullptr) {
      obj.setServices(ebpf_mngr_->getDebugStatus());
    }
    if (pinned_mngr_ != nullptr) {
      obj.setPinnedMaps(pinned_mngr_->getDebugStatus());
    }
  }

  if (pipeline_ != nullptr) {
    obj.setPipeline(pipeline_->getDebugStatus());
  }

  out[JKEY_DBGSERVER_DAEMON] = obj;
}

/**
 * @brief 更新配置文件
 *
 * @param config 配置文件对象
 */
void Daemon::update(const Configs &config) {
  ASSERT(pipeline_ != nullptr);
  pipeline_->submit(config);
}

/**
 * @brief 设置单生产者-单消费者队列
 *
 * @param queue
 */
void Daemon::setStatusQueue(std::shared_ptr<QueueDaemonMonitor> queue) { status_queue_ = queue; }

/**
 * @brief 将一份指标推入监控队列
 *
 * @note 队列满时直接丢弃，不阻塞生产线程
 * @param status 指标 JSON 对象
 */
void Daemon::publish(const nlohmann::json &status) {
  if (!status.contains(JKEY_METRICS_METRICS) || status.at(JKEY_METRICS_METRICS).empty()) {
    return;
  }

  std::shared_ptr<QueueDaemonMonitor> queue{};
  {
    std::lock_guard<std::mutex> lock{queue_mutex_};
    queue = status_queue_;
  }
  if (queue != nullptr && !queue->full()) {
    queue->push(status);
  }
}

/**
 * @brief Daemon 生产者事件循环
 *
 */
void Daemon::produceLoop() noexcept {
  constexpr int sleep_time_sec = 1;

  while (running_.load()) {
    try {
      if (ebpf_mngr_ != nullptr) {
        auto status = ebpf_mngr_->getPrometheusStatus();
        for (const auto &stat : status) {
          publish(stat);
        }
      }

      if (meminfo_ != nullptr) {
        publish(nlohmann::json(meminfo_->collect()));
      }
    } catch (const except::Exception &exc) {
      LOG(error, "Daemon collect iteration dropped: {}\nDaemon stackframe:\n{}", exc.what(),
          exc.stackFrame());
    } catch (const std::exception &exc) {
      LOG(error, "Daemon collect iteration dropped: {}", exc.what());
    }

    std::this_thread::sleep_for(std::chrono::seconds(sleep_time_sec));
  }
}

} // namespace daemon
} // namespace hebpf
