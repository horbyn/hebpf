// clang-format off
#include "config_pipeline.h"
#include <chrono>
#include <future>
#include <utility>
#include "src/common/assert.h"
#include "src/common/common.h"
#include "src/common/enum_name.hpp"
#include "src/ebpf/ebpf_manager.h"
#include "src/ebpf/pinned_map_manager.h"
#include "src/ebpf/region.h"
#include "src/event/event.h"
#include "config_manager.h"
// clang-format on

namespace hebpf {
namespace daemon {

ConfigPipeline::ConfigPipeline(std::shared_ptr<io::ExecutorIf> executor,
                               std::weak_ptr<event::EventBusIf> bus)
    : executor_{executor}, bus_{bus} {}

ConfigPipeline::~ConfigPipeline() { stop(); }

/**
 * @brief 绑定各阶段的对象
 *
 * @param region Region 对象
 * @param pinned pinned map 管理器
 * @param ebpf eBPF 管理器
 * @param conf 配置管理器
 */
void ConfigPipeline::bind(std::weak_ptr<ebpf::Region> region,
                          std::weak_ptr<ebpf::PinnedMapManager> pinned,
                          std::weak_ptr<ebpf::EbpfManager> ebpf,
                          std::weak_ptr<ConfigManager> conf) {
  region_ = std::move(region);
  pinned_ = std::move(pinned);
  ebpf_ = std::move(ebpf);
  conf_ = std::move(conf);
}

/**
 * @brief 提交一份新配置
 * @note 多次提交配置仅保留最后一份
 *
 * @param configs 配置
 */
void ConfigPipeline::submit(Configs configs) {
  if (closed_.load()) {
    // 关闭后提交的配置直接丢弃
    LOG(warn, "Pipeline is closed, configuration update dropped");
    return;
  }

  auto executor = executor_.lock();
  if (executor == nullptr) {
    LOG(error, "Executor is gone, configuration update dropped");
    return;
  }

  // 任务可能在 executor 里排队很久，期间本对象可能已被析构，因此只捕获 weak_ptr
  auto self = weak_from_this();
  executor->post(io::TaskCb{FUNCTION_LINE, [self, cfg = std::move(configs)]() mutable {
                              auto pipeline = self.lock();
                              if (pipeline == nullptr) {
                                return; // 流水线已析构，任务作废
                              }

                              try {
                                pipeline->enqueue(std::move(cfg));
                              } catch (const std::exception &exc) {
                                GLOBAL_LOG(error, "Failed to enqueue configuration: {}",
                                           exc.what());
                              }
                            }});
}

/**
 * @brief 停止流水线
 *
 * @note caller 负责先 stop() 再析构，因为引入了 future-promise
 *
 * @note 原则是 "停止后新的配置不许进，正在跑的配置只许往回退，不许往前走"
 * @note pipeline 停止后投递一个屏障任务，等待在 executor 回滚（此时调用 pipeline 的线程阻塞）
 */
void ConfigPipeline::stop() {
  if (closed_.exchange(true)) {
    return;
  }

  auto executor = executor_.lock();
  if (executor == nullptr) {
    return;
  }

  auto barrier = std::make_shared<std::promise<void>>();
  auto drained = barrier->get_future();

  // 这里捕获 this 是安全的：stop() 会阻塞到本任务执行完毕
  executor->post(io::TaskCb{FUNCTION_LINE, [this, barrier] {
                              try {
                                // 先清空槽位，避免回滚后又启动下一个事务
                                pending_.reset();
                                if (tx_ != nullptr) {
                                  rollback();
                                }
                              } catch (const std::exception &exc) {
                                LOG(error, "Pipeline shutdown rollback failed: {}", exc.what());
                                tx_.reset();
                                busy_ = false;
                              }
                              barrier->set_value();
                            }});

  if (drained.wait_for(std::chrono::seconds(SHUTDOWN_TIMEOUT_SEC)) != std::future_status::ready) {
    LOG(error, "Timed out waiting for the pipeline to drain");
  }

  // 在第一个屏障任务阻塞过程中，可能会有其他任务推入 executor，因此设置第二个屏障
  // 这个屏障不捕获 this，因此即使本对象随后被销毁也是安全的
  auto idle = std::make_shared<std::promise<void>>();
  auto idle_done = idle->get_future();
  executor->post(io::TaskCb{FUNCTION_LINE, [idle] { idle->set_value(); }});
  if (idle_done.wait_for(std::chrono::seconds(SHUTDOWN_TIMEOUT_SEC)) != std::future_status::ready) {
    LOG(error, "Timed out waiting for the pipeline to become idle");
  }
}

/**
 * @brief 获取调试状态
 *
 * @return nlohmann::json 最近一次阶段变化
 */
nlohmann::json ConfigPipeline::getDebugStatus() const {
  std::lock_guard<std::mutex> lock{status_mutex_};
  return last_status_;
}

/**
 * @brief 入队
 *
 * @param configs 配置
 */
void ConfigPipeline::enqueue(Configs configs) {
  if (closed_.load()) {
    return;
  }

  // 因为容量是 1，所以新值直接覆盖旧值，中间版本在这里被丢弃
  pending_ = std::move(configs);
  pending_rev_ = ++rev_counter_;
  LOG(debug, "Configuration revision {} queued", pending_rev_);

  if (!busy_) {
    startNext();
  }
}

/**
 * @brief 取出 pending 的配置，开启一个新事务
 *
 */
void ConfigPipeline::startNext() {
  if (busy_ || !pending_.has_value()) {
    return;
  }

  auto conf = conf_.lock();
  auto ebpf = ebpf_.lock();
  if (conf == nullptr || ebpf == nullptr) {
    LOG(error, "Configuration revision {} dropped: dependency was destroyed", pending_rev_);
    pending_.reset();
    return;
  }

  auto revision = pending_rev_;
  auto configs = pending_->getEbpfs();
  pending_.reset();

  auto diff = std::make_shared<std::vector<Diff>>();
  auto map = conf->computeDiff(configs, diff);
  if (map == nullptr || map->empty()) {
    LOG(debug, "Configuration revision {} introduces no effective change", revision);
    return;
  }

  tx_ = std::make_shared<event::Tx>(revision, std::move(configs), std::move(map), std::move(diff),
                                    ebpf->getServices());
  busy_ = true;
  prog_array_touched_ = false;

  LOG(info, "Configuration revision {} started with {} hook(s)", revision, tx_->map->size());
  notify(event::PipelinePhase::Started, event::Stage::Idle, {});

  step();
}

/**
 * @brief 执行当前阶段
 *
 */
void ConfigPipeline::step() {
  if (tx_ == nullptr) {
    return;
  }

  bool ok = false;
  try {
    switch (tx_->stage) {
    case event::Stage::Region:
      ok = runRegion();
      break;
    case event::Stage::Hash:
      ok = runHash();
      break;
    case event::Stage::Ebpf:
      ok = runEbpf();
      break;
    case event::Stage::ProgArray:
      ok = runProgArray();
      break;
    case event::Stage::Commit:
      ok = runCommit();
      break;
    default:
      ok = false;
      break;
    } // end switch-case()
  } catch (const std::exception &exc) {
    if (tx_ == nullptr) {
      return;
    }
    tx_->reason = fmt::format("stage {} threw: {}", enumName(tx_->stage), exc.what());
    LOG(error, "Configuration revision {} threw at stage {}: {}", tx_->revision,
        enumName(tx_->stage), exc.what());
    rollback();
    return;
  } // end try-catch

  if (!ok) {
    rollback();
    return;
  }

  tx_->done.push_back(tx_->stage);
  notify(event::PipelinePhase::StageDone, tx_->stage, {});

  advance();

  if (tx_->stage == event::Stage::Done) {
    finish();
    return;
  }

  // 下一阶段重新入队
  requeue();
}

/**
 * @brief 事务进入下一阶段，重新投递
 *
 * @note 投递可以让取消、超时、关闭等回退操作抢占 pipeline
 */
void ConfigPipeline::requeue() {
  auto executor = executor_.lock();
  if (executor == nullptr) {
    rollback();
    return;
  }

  // 这个任务会在队列里等待下一次调度，期间本对象可能已被 stop() 回收，因此只捕获 weak_ptr
  auto self = weak_from_this();
  executor->post(io::TaskCb{FUNCTION_LINE, [self] {
                              auto pipeline = self.lock();
                              if (pipeline == nullptr) {
                                return; // 流水线已析构
                              }
                              if (pipeline->tx_ == nullptr) {
                                return; // 已被 stop() 回收
                              }
                              if (pipeline->closed_.load()) {
                                // 如果 pipeline 已停止，不许执行下一阶段事务
                                pipeline->rollback();
                                return;
                              }

                              try {
                                pipeline->step();
                              } catch (const std::exception &exc) {
                                GLOBAL_LOG(error, "Pipeline step failed: {}", exc.what());
                                if (pipeline->tx_ != nullptr) {
                                  pipeline->tx_->reason = exc.what();
                                  pipeline->rollback();
                                }
                              }
                            }});
}

/**
 * @brief 前进到下一阶段
 *
 */
void ConfigPipeline::advance() {
  if (tx_ == nullptr) {
    return;
  }

  switch (tx_->stage) {
  case event::Stage::Region:
    tx_->stage = event::Stage::Hash;
    break;
  case event::Stage::Hash:
    tx_->stage = event::Stage::Ebpf;
    break;
  case event::Stage::Ebpf:
    tx_->stage = event::Stage::ProgArray;
    break;
  case event::Stage::ProgArray:
    tx_->stage = event::Stage::Commit;
    break;
  case event::Stage::Commit:
    tx_->stage = event::Stage::Done;
    break;
  default:
    tx_->stage = event::Stage::Done;
    break;
  } // end switch-case()
}

/**
 * @brief 回滚事务，即出栈 undo（撤销已完成的阶段）
 */
void ConfigPipeline::rollback() {
  if (tx_ == nullptr) {
    return;
  }

  // 整个回滚过程所有依赖对象都需要存活
  auto region = region_.lock();
  auto pinned = pinned_.lock();
  auto ebpf = ebpf_.lock();
  if (region == nullptr || pinned == nullptr || ebpf == nullptr) {
    LOG(error, "Configuration revision {} cannot be fully rolled back: dependency was destroyed",
        tx_->revision);
  }

  LOG(error, "Configuration revision {} failed at stage {}: {}", tx_->revision,
      enumName(tx_->stage), tx_->reason);
  notify(event::PipelinePhase::RolledBack, tx_->stage, tx_->reason);

  while (!tx_->done.empty()) {
    auto stage = tx_->done.back();
    tx_->done.pop_back();

    try {
      switch (stage) {
      case event::Stage::Region:
        if (region != nullptr) {
          region->undo(*tx_);
        }
        break;
      case event::Stage::Hash:
        if (pinned != nullptr) {
          pinned->undoHash();
        }
        break;
      case event::Stage::Ebpf:
        if (ebpf != nullptr) {
          ebpf->undoEbpf(*tx_);
        }
        break;
      default:
        break;
      } // end switch-case()
      LOG(info, "Rolled back stage {}", enumName(stage));
    } catch (const std::exception &exc) {
      LOG(error, "Undo of stage {} threw: {}", enumName(stage), exc.what());
    }
  } // end while()

  // prog_array 里存的是程序 fd，读回来无法反写，只能重放上一次提交的配置
  if (prog_array_touched_) {
    restoreProgArray();
  }

  tx_.reset();
  busy_ = false;
  prog_array_touched_ = false;

  // pending 里如果有更新的配置，它是另一份配置而不是本次失败的重试，可以继续
  if (pending_.has_value()) {
    try {
      startNext();
    } catch (const std::exception &exc) {
      LOG(error, "Failed to start the next configuration: {}", exc.what());
      busy_ = false;
      tx_.reset();
    }
  }
}

/**
 * @brief 提交事务
 *
 */
void ConfigPipeline::finish() {
  if (tx_ == nullptr) {
    return;
  }

  committed_rev_ = tx_->revision;
  notify(event::PipelinePhase::Committed, event::Stage::Done, {});
  LOG(info, "Configuration revision {} committed", committed_rev_);

  tx_.reset();
  busy_ = false;
  prog_array_touched_ = false;

  if (pending_.has_value() && pending_rev_ > committed_rev_) {
    try {
      startNext();
    } catch (const std::exception &exc) {
      LOG(error, "Failed to start the next configuration: {}", exc.what());
      busy_ = false;
      tx_.reset();
    }
  }
}

/**
 * @brief 用上一次成功提交的配置重放 prog_array
 *
 * @note prog_array 的值是程序 fd（内核会转成 prog_id），无法像 id hash 那样精确撤销，
 *       因此在回滚后重放一次已提交的配置，把尾调用链恢复回来
 */
void ConfigPipeline::restoreProgArray() {
  auto conf = conf_.lock();
  auto pinned = pinned_.lock();
  auto ebpf = ebpf_.lock();
  if (conf == nullptr || pinned == nullptr || ebpf == nullptr) {
    LOG(error, "Cannot restore prog array: dependency was destroyed");
    return;
  }

  auto committed = conf->getCommittedMap();
  if (committed == nullptr || committed->empty()) {
    return;
  }

  auto revision = (tx_ != nullptr) ? tx_->revision : committed_rev_;
  auto recover = std::make_shared<event::Tx>(revision, std::move(committed), ebpf->getServices());

  try {
    if (!pinned->applyProgArray(*recover)) {
      LOG(error, "Failed to restore prog array after rollback");
    } else {
      LOG(info, "Prog array restored from the last committed configuration");
    }
  } catch (const std::exception &exc) {
    LOG(error, "Restoring prog array threw: {}", exc.what());
  }
}

/**
 * @brief 发布阶段变化通知
 *
 * @param phase 阶段变化
 * @param stage 阶段
 * @param detail 详情
 */
void ConfigPipeline::notify(event::PipelinePhase phase, event::Stage stage,
                            const std::string &detail) {
  auto revision = (tx_ != nullptr) ? tx_->revision : pending_rev_;

  try {
    if (auto bus = bus_.lock()) {
      bus->publish(event::PipelineEvent{revision, phase, stage, detail});
    }
  } catch (const std::exception &exc) {
    LOG(warn, "Publishing pipeline notification failed: {}", exc.what());
  }

  nlohmann::json status{{"revision", revision},
                        {"phase", std::string{enumName(phase)}},
                        {"stage", std::string{enumName(stage)}},
                        {"detail", detail}};

  std::lock_guard<std::mutex> lock{status_mutex_};
  last_status_ = std::move(status);
}

/**
 * @brief 阶段 Region：分配 prog_array 区段
 */
bool ConfigPipeline::runRegion() {
  auto region = region_.lock();
  if (region == nullptr) {
    tx_->reason = "Region was destroyed before the transaction finished";
    return false;
  }
  return region->apply(*tx_);
}

/**
 * @brief 阶段 Hash：写入 id -> index 哈希表
 */
bool ConfigPipeline::runHash() {
  auto pinned = pinned_.lock();
  if (pinned == nullptr) {
    tx_->reason = "Pinned map manager was destroyed before the transaction finished";
    return false;
  }
  return pinned->applyHash(*tx_);
}

/**
 * @brief 阶段 Ebpf：加载/卸载 eBPF 程序
 *
 * @note 热更新
 */
bool ConfigPipeline::runEbpf() {
  auto ebpf = ebpf_.lock();
  if (ebpf == nullptr) {
    tx_->reason = "eBPF manager was destroyed before the transaction finished";
    return false;
  }
  return ebpf->applyEbpf(*tx_);
}

/**
 * @brief 阶段 ProgArray：填充尾调用程序数组
 */
bool ConfigPipeline::runProgArray() {
  auto pinned = pinned_.lock();
  if (pinned == nullptr) {
    tx_->reason = "Pinned map manager was destroyed before the transaction finished";
    return false;
  }

  prog_array_touched_ = true;
  return pinned->applyProgArray(*tx_);
}

/**
 * @brief 阶段 Commit：缓存配置
 */
bool ConfigPipeline::runCommit() {
  auto conf = conf_.lock();
  if (conf == nullptr) {
    tx_->reason = "Config manager was destroyed before the transaction finished";
    return false;
  }
  conf->onCommit(*tx_);

  // 提交后丢弃 Hash 阶段的撤销日志
  if (auto pinned = pinned_.lock()) {
    pinned->commitHash();
  } else {
    LOG(warn, "Pinned map manager was destroyed, the hash undo log is not dropped");
  }

  return true;
}

} // namespace daemon
} // namespace hebpf
