#pragma once

// clang-format off
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include "src/data/queue_if.h"
#include "src/ebpf/ringbuffer_if.h"
#include "src/io/io_if.h"
#include "pinned_map_if.h"
// clang-format on

namespace hebpf {
namespace ebpf {

/**
 * @brief 管理 pinned ring buffer map
 */
class RingBufferMap : public PinnedMapBase {
public:
  static constexpr uint32_t MAX_EVENT_TYPES{256};

  explicit RingBufferMap(std::string_view map_name, size_t map_size,
                         std::weak_ptr<io::IoIf> io_ctx);

  RingBufferMap(const RingBufferMap &) = delete;
  RingBufferMap &operator=(const RingBufferMap &) = delete;

  bool init() override;
  nlohmann::json getDebugStatus() override;

  bool registerQueue(std::shared_ptr<QueueRaw> queue);
  bool unregisterQueue(uint32_t type);

private:
  int onEvent(const void *data, size_t size);
  bpf_map_type getMapType() const override;
  size_t getKeySize() const override;
  size_t getValueSize() const override;

  std::string map_name_{};
  size_t map_size_;
  std::weak_ptr<io::IoIf> io_ctx_;

  std::unique_ptr<RingbufferIf> ringbuf_;
  struct Stats {
    uint64_t bad_size{0};
    uint64_t bad_type{0};
    uint64_t unhandled_type{0};
    uint64_t queue_drop[MAX_EVENT_TYPES]{};
    uint64_t enqueued[MAX_EVENT_TYPES]{};
  } stats_;
  std::array<std::shared_ptr<QueueRaw>, MAX_EVENT_TYPES> queues_{};
};

} // namespace ebpf
} // namespace hebpf
