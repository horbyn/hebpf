// clang-format off
#include "pinned_ringbuffer_map.h"
#include <bpf/bpf.h>
#include <unistd.h>
#include "src/common/assert.h"
#include "src/common/common.h"
#include "src/common/exception.h"
#include "src/ebpf/ebpf_ringbuf.h"
#include "src/ebpf/ringbuffer.h"
#include "src/fd/fd.h"
// clang-format on

namespace hebpf {
namespace ebpf {

RingBufferMap::RingBufferMap(std::string_view map_name, size_t map_size,
                             std::weak_ptr<io::IoIf> io_ctx)
    : map_name_{map_name}, map_size_{map_size}, io_ctx_{io_ctx} {}

/**
 * @brief 初始化公共 map，若已存在则打开，否则创建并 pin
 * @return true 成功，false 失败
 */
bool RingBufferMap::init() {
  if (initialized_.load()) {
    return true;
  }

  ASSERT(!map_name_.empty());
  ASSERT(map_size_ > 0);

  if (!createPinnedInfo(map_name_, map_size_)) {
    return false;
  }

  ringbuf_ = std::make_unique<Ringbuffer>(
      std::make_unique<Fd>(getPinnedFd()), io_ctx_,
      ebpf::Ringbuffer::RingbufferCb{
          FUNCTION_LINE, [this](void *data, size_t len) { return onEvent(data, len); }});
  ringbuf_->init();

  initialized_.store(true);
  return true;
}

/**
 * @brief 获取 eBPF ring buffer 的数据信息对接 Debug 服务器
 *
 * @return nlohmann::json JSON 对象
 */
nlohmann::json RingBufferMap::getDebugStatus() {
  // TODO: 从 stats_ 中读取
  throw EXCEPT("not implemented");
}

/**
 * @brief 向 ringbuf 注册一个队列
 *
 * @param queue 队列
 * @return true 成功
 * @return false 失败
 */
bool RingBufferMap::registerQueue(std::shared_ptr<QueueRaw> queue) {
  if (queue == nullptr) {
    return false;
  }

  auto type = queue->getType();
  if (type == 0 || type >= MAX_EVENT_TYPES) {
    return false;
  }

  // 注册发生在配置流水线线程、读取发生在 reactor 线程
  // 因此 queues_ 的读写必须使用原子的 shared_ptr 操作
  if (std::atomic_load(&queues_[type]) != nullptr) {
    return true;
  }

  std::atomic_store(&queues_[type], std::move(queue));

  return true;
}

/**
 * @brief 向 ringbuf 注销一个队列
 *
 * @param type 队列类型
 * @return true 成功
 * @return false 失败
 */
bool RingBufferMap::unregisterQueue(uint32_t type) {
  if (type == 0 || type >= MAX_EVENT_TYPES) {
    return false;
  }

  std::atomic_store(&queues_[type], std::shared_ptr<QueueRaw>{});
  return true;
}

/**
 * @brief 事件发生的数据解析回调
 *
 * @param data 内核态数据（包含 ringbuf 首部）
 * @param size 内核态数据长度
 *
 * @return 0 成功
 * @return 非 0 失败
 */
int RingBufferMap::onEvent(const void *data, size_t size) {
  if (size < sizeof(ringbuf_comm_hdr_t)) {
    ++stats_.bad_size;
    return -1;
  }

  const auto *hdr = static_cast<const ringbuf_comm_hdr_t *>(data);

  auto type = hdr->type;
  if (type == 0 || type >= MAX_EVENT_TYPES) {
    ++stats_.bad_type;
    return -1;
  }

  auto queue = std::atomic_load(&queues_[type]);
  if (queue == nullptr) {
    ++stats_.unhandled_type;
    return -1;
  }

  if (!queue->pushBytes(data, size)) {
    ++stats_.queue_drop[type];
    return -1;
  }

  ++stats_.enqueued[type];
  return 0;
}

/**
 * @brief 获取 map 类型
 *
 * @return bpf_map_type 类型
 */
bpf_map_type RingBufferMap::getMapType() const { return BPF_MAP_TYPE_RINGBUF; }

/**
 * @brief 获取 key 大小
 *
 * @return size_t 大小
 */
size_t RingBufferMap::getKeySize() const { return 0; }

/**
 * @brief 获取 value 大小
 *
 * @return size_t 大小
 */
size_t RingBufferMap::getValueSize() const { return 0; }

} // namespace ebpf
} // namespace hebpf
