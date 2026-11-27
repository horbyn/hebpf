#pragma once

// clang-format off
#include "queue.h"
// clang-format on

namespace hebpf {

template <typename T>
Queue<T>::Queue()
    : queue_{}, capacity_{MAX_QUEUE_SIZE}, cond_not_full_{}, cond_not_empty_{}, stopped_{false},
      event_type_{0} {}

template <typename T>
Queue<T>::Queue(size_t capacity, uint32_t event_type) : Queue{} {
  capacity_ = capacity;
  event_type_ = event_type;
}

/**
 * @brief 获取事件类型
 *
 * @return uint32_t 类型枚举值
 */
template <typename T>
uint32_t Queue<T>::getType() const noexcept {
  return event_type_;
}

/**
 * @brief 裸数据推送队列
 *
 * @tparam T 包含公共首部的类型
 * @param data 包含公共首部的数据
 * @param size 包含公共首部的数据长度
 * @return true 成功
 * @return false 失败
 */
template <typename T>
bool Queue<T>::pushBytes(const void *data, size_t size) {
  if (data == nullptr) {
    return false;
  }

  if (size < sizeof(T)) {
    return false;
  }

  T item{};
  if constexpr (std::is_trivially_copyable_v<T>) {
    std::memcpy(&item, data, sizeof(T));
  } else {
    // TODO: 暂时不支持 non-trivially_copyable 类型
    return false;
  }
  this->push(std::move(item));
  return true;
}

/**
 * @brief 元素入队
 *
 * @tparam T 元素类型
 * @param value 元素
 */
template <typename T>
void Queue<T>::push(const T &value) {
  std::unique_lock<std::mutex> lock{mutex_};
  cond_not_full_.wait(lock, [this] { return queue_.size() < capacity_ || stopped_.load(); });
  if (stopped_.load()) {
    return;
  }
  queue_.push(value);
  cond_not_empty_.notify_one();
}

/**
 * @brief 元素入队
 *
 * @tparam T 元素类型
 * @param value 元素
 */
template <typename T>
void Queue<T>::push(T &&value) {
  std::unique_lock<std::mutex> lock{mutex_};
  cond_not_full_.wait(lock, [this] { return queue_.size() < capacity_ || stopped_.load(); });
  if (stopped_.load()) {
    return;
  }
  queue_.push(std::move(value));
  cond_not_empty_.notify_one();
}

/**
 * @brief 元素出队
 *
 * @tparam T 元素类型
 * @return std::optional<T> 元素
 */
template <typename T>
std::optional<T> Queue<T>::pop() {
  {
    std::unique_lock<std::mutex> lock{mutex_};
    cond_not_empty_.wait(lock, [this] { return !queue_.empty() || stopped_.load(); });
  }
  return tryPop();
}

/**
 * @brief 判断队头元素
 *
 * @tparam T 元素类型
 * @return std::optional<T> 队头有元素可以出队，没有返回空
 */
template <typename T>
std::optional<T> Queue<T>::tryPop() {
  std::lock_guard<std::mutex> lock{mutex_};
  if (stopped_.load() || (!stopped_.load() && queue_.empty())) {
    return std::nullopt;
  }
  T value = std::move(queue_.front());
  queue_.pop();
  cond_not_full_.notify_one();
  return value;
}

/**
 * @brief 判断队列是否为空
 *
 * @tparam T 元素类型
 * @return true 空
 * @return false 非空
 */
template <typename T>
bool Queue<T>::empty() const {
  std::lock_guard<std::mutex> lock{mutex_};
  return queue_.empty();
}

/**
 * @brief 启动队列
 *
 */
template <typename T>
void Queue<T>::start() {
  stopped_.store(false);
}

/**
 * @brief 停止队列
 */
template <typename T>
void Queue<T>::stop() {
  stopped_.store(true);
  cond_not_empty_.notify_all();
  cond_not_full_.notify_all();
}

/**
 * @brief 判断队列满
 *
 * @return true 是的
 * @return false 不是
 */
template <typename T>
bool Queue<T>::full() const {
  std::lock_guard<std::mutex> lock{mutex_};
  return queue_.size() >= capacity_;
}

/**
 * @brief 批量取出所有数据，并清空队列
 *
 * @return std::vector<T> 包含所有提取出的元素
 */
template <typename T>
std::vector<T> Queue<T>::drain() {
  std::vector<T> out{};
  std::lock_guard<std::mutex> lock{mutex_};

  if (queue_.empty()) {
    return out;
  }

  out.reserve(queue_.size());

  while (!queue_.empty()) {
    out.push_back(std::move(queue_.front()));
    queue_.pop();
  }

  return out;
}

} // namespace hebpf
