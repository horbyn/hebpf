// clang-format off
#include "executor.h"
#include <string>
#include "src/thread/thread.h"
// clang-format on

namespace hebpf {
namespace io {

Executor::Executor(std::string_view name, std::size_t threads)
    : strand_{boost::asio::make_strand(io_ctx_)}, work_{boost::asio::make_work_guard(io_ctx_)} {
  if (threads == 0) {
    threads = 1;
  }

  auto thread_name = std::string{name};
  for (std::size_t index = 0; index < threads; ++index) {
    auto worker = std::make_unique<thread::Thread>();
    if (threads == 1) {
      worker->setName(thread_name);
    } else {
      worker->setName(fmt::format("{}-{}", thread_name, index));
    }
    worker->start([this] { run(); });
    workers_.push_back(std::move(worker));
  } // end for()
}

Executor::~Executor() {
  stop();

  for (auto &worker : workers_) {
    if (worker != nullptr && worker->joinable()) {
      worker->join();
    }
  }
}

/**
 * @brief 获取内部 io_context
 *
 * @return boost::asio::io_context& 内部对象
 */
boost::asio::io_context &Executor::getIoContext() { return io_ctx_; }

/**
 * @brief 获取内部 strand
 *
 * @return StrandType& 内部对象
 */
StrandType &Executor::getStrand() { return strand_; }

/**
 * @brief 投递任务
 *
 * @param task 任务
 */
void Executor::post(TaskCb task) {
  if (stopped_.load()) {
    return;
  }

  boost::asio::post(strand_, std::function<void()>{[task = std::move(task)]() mutable { task(); }});
}

/**
 * @brief 停止执行器
 *
 */
void Executor::stop() {
  if (stopped_.exchange(true)) {
    return;
  }
  work_.reset();
  io_ctx_.stop();
}

/**
 * @brief 工作线程入口
 *
 */
void Executor::run() noexcept {
  try {
    io_ctx_.run();
  } catch (const std::exception &exc) {
    GLOBAL_LOG(error, "Executor loop stopped by exception: {}", exc.what());
  }
}

} // namespace io
} // namespace hebpf
