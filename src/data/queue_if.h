#pragma once

// clang-format off
#include <optional>
#include <vector>
#include "nlohmann/json.hpp"
// clang-format on

namespace hebpf {

constexpr int MAX_QUEUE_SIZE = 4 * 1024 * 1024;

class QueueRaw {
public:
  virtual ~QueueRaw() = default;

  // 这个队列要处理的事件
  virtual uint32_t getType() const noexcept = 0;

  // 裸数据推送队列
  virtual bool pushBytes(const void *data, size_t size) = 0;
};

template <typename T>
class QueueIf : public QueueRaw {
public:
  virtual void push(const T &elem) = 0;
  virtual void push(T &&elem) = 0;
  virtual std::optional<T> pop() = 0;
  virtual std::optional<T> tryPop() = 0;
  virtual bool empty() const = 0;
  virtual void start() = 0;
  virtual void stop() = 0;
  virtual bool full() const = 0;
  virtual std::vector<T> drain() = 0;
};

using QueueDaemonMonitor = QueueIf<nlohmann::json>;

} // namespace hebpf
