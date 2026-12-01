#pragma once

// clang-format off
#include "ebpf_if.h"
#include <bpf/libbpf.h>
#include "src/common/assert.h"
#include "src/common/exception.h"
#include "src/fd/fd_if.h"
#include "ebpf_common.h"
// clang-format on

namespace hebpf {
namespace ebpf {

template <typename T>
EbpfSkelIf<T>::EbpfSkelIf(std::unique_ptr<T> skel)
    : skel_{std::move(skel)}, type_{daemon::HookType::UNKNOWN} {}

template <typename T>
EbpfSkelIf<T>::EbpfSkelIf(EbpfSkelIf &&other) noexcept
    : skel_{std::move(other.skel_)}, io_ctx_{std::move(other.io_ctx_)}, type_{other.type_} {}

template <typename T>
EbpfSkelIf<T> &EbpfSkelIf<T>::operator=(EbpfSkelIf &&other) noexcept {
  if (this != &other) {
    skel_ = std::move(other.skel_);
    io_ctx_ = std::move(other.io_ctx_);
    type_ = other.type_;
  }
  return *this;
}

template <typename T>
EbpfSkelIf<T>::operator bool() const {
  return skel_ != nullptr;
}

/**
 * @brief 打开 eBPF 程序
 */
template <typename T>
void EbpfSkelIf<T>::open() {
  if (skel_ == nullptr) {
    struct bpf_object_open_opts opts{};
    opts.sz = sizeof(opts);
    opts.pin_root_path = PATH_BPFFS;
    skel_ = std::unique_ptr<T>(T::open(&opts));
  }
}

/**
 * @brief 设置绑定类型
 * @note 仅针对一个源文件定义多个 hook 的 eBPF 程序
 *
 * @param type 绑定类型
 */
template <typename T>
void EbpfSkelIf<T>::setHook(daemon::HookType type) {
  type_ = type;
}

/**
 * @brief 加载 eBPF 程序
 *
 * @note 加载失败会抛出异常
 */
template <typename T>
void EbpfSkelIf<T>::load() {
  ASSERT(skel_ != nullptr);
  if (skel_->load(skel_.get()) < 0) {
    throw EXCEPT("Failed to load BPF program", true);
  }
}

/**
 * @brief 将 eBPF 程序绑定到程序段
 *
 * @note 绑定失败会抛出异常
 */
template <typename T>
void EbpfSkelIf<T>::attach() {
  ASSERT(skel_ != nullptr);
  if (skel_->attach(skel_.get()) < 0) {
    throw EXCEPT("Failed to attach BPF program", true);
  }
}

/**
 * @brief 取消 eBPF 绑定
 *
 */
template <typename T>
void EbpfSkelIf<T>::detach() {
  ASSERT(skel_ != nullptr);
  skel_->detach(skel_.get());
}

/**
 * @brief 销毁 eBPF 程序
 *
 */
template <typename T>
void EbpfSkelIf<T>::destroy() {
  ASSERT(skel_ != nullptr);
  skel_->destroy(skel_.get());
  skel_.release(); // libbpf 的 skeleton 在 destroy()（上一行代码）会释放内存
}

/**
 * @brief 启动 eBPF 程序
 *
 * @note 普通 eBPF 程序只会加载而不会绑定
 *
 * @param io_ctx io 模块
 * @note io 模块只有存在的时候，才会赋值
 *
 * @return true 启动成功
 * @return false 启动失败
 */
template <typename T>
bool EbpfSkelIf<T>::start(std::weak_ptr<io::IoIf> io_ctx) {
  if (io_ctx.lock() != nullptr) {
    io_ctx_ = io_ctx;
  }
  if (!static_cast<bool>(io_ctx_.lock())) {
    return false;
  }

  this->open();
  if (this->skel_ == nullptr) {
    return false;
  }

  this->load();
  if (daemon::ConfigEbpf::isScheduler(getName())) {
    // 仅 scheduler 进行绑定
    this->attach();
  }

  return true;
}

/**
 * @brief 停止程序
 *
 */
template <typename T>
void EbpfSkelIf<T>::stop() {
  this->detach();
  this->destroy();
}

/**
 * @brief 获取 eBPF 内核态程序收集的状态信息对接 Prometheus
 *
 * @return nlohmann::json JSON 对象
 */
template <typename T>
nlohmann::json EbpfSkelIf<T>::getPrometheusStatus() {
  return nlohmann::json();
}

/**
 * @brief 获取 eBPF 内核态程序收集的状态信息对接 Debug 服务器
 *
 * @return nlohmann::json JSON 对象
 */
template <typename T>
nlohmann::json EbpfSkelIf<T>::getDebugStatus() const {
  return nlohmann::json();
}

/**
 * @brief 获取主 eBPF 程序的 fd（用于尾调用链）
 * @param hook_type 绑定类型
 *
 * @return int 程序信息数组, 若不存在则返回 FD_INVALID
 */
template <typename T>
int EbpfSkelIf<T>::getRunningFd([[maybe_unused]] daemon::HookType hook_type) const {
  return FD_INVALID;
}

/**
 * @brief 获取事件队列
 *
 * @return std::shared_ptr<QueueRaw> 队列
 */
template <typename T>
std::shared_ptr<QueueRaw> EbpfSkelIf<T>::getQueue() {
  return nullptr;
}

/**
 * @brief 修改 eBPF 程序配置
 *
 * @param config 配置对象
 *
 * @return true 修改成功，false 修改失败
 */
template <typename T>
bool EbpfSkelIf<T>::onConfigUpdate([[maybe_unused]] const nlohmann::json &config) {
  return true;
}

} // namespace ebpf
} // namespace hebpf
