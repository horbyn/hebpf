#pragma once

// clang-format off
#include <atomic>
#include <cstddef>
#include <functional>
#include <memory>
#include <string_view>
#include <vector>
#include <boost/asio.hpp>
#include "src/callback/callback.h"
#include "src/log/logger.h"
#include "src/thread/thread_if.h"
// clang-format on

namespace hebpf {
namespace io {

constexpr std::string_view NAME_EXECUTOR{"hebpf-exec"};

using StrandType = boost::asio::strand<boost::asio::io_context::executor_type>;

using TaskCb = common::Callback<void()>;

/**
 * @brief 串行执行器接口
 *
 */
class ExecutorIf {
public:
  virtual ~ExecutorIf() = default;

  virtual boost::asio::io_context &getIoContext() = 0;
  virtual StrandType &getStrand() = 0;
  virtual void post(TaskCb task) = 0;
  virtual void stop() = 0;
};

/**
 * @brief 串行执行器：io_context + strand + 若干工作线程
 *
 */
class Executor final : public ExecutorIf, public log::Loggable<log::Id::io> {
public:
  explicit Executor(std::string_view name = NAME_EXECUTOR, std::size_t threads = 1);
  ~Executor() override;

  Executor(const Executor &) = delete;
  Executor &operator=(const Executor &) = delete;

  boost::asio::io_context &getIoContext() override;
  StrandType &getStrand() override;
  void post(TaskCb task) override;
  void stop() override;

private:
  void run() noexcept;

  boost::asio::io_context io_ctx_;
  StrandType strand_;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work_;
  std::vector<std::unique_ptr<thread::ThreadIf>> workers_;
  std::atomic<bool> stopped_{false};
};

} // namespace io
} // namespace hebpf
