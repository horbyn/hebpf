#pragma once

// clang-format off
#include <bpf/bpf.h>
#include <array>
#include <atomic>
#include <memory>
#include <string>
#include <string_view>
#include "nlohmann/json.hpp"
#include "src/daemon/configs.hpp"
#include "src/fd/fd_if.h"
#include "src/log/logger.h"
#include "ebpf_common.h"
#include "hebpf_version.h"
// clang-format on

namespace hebpf {
namespace ebpf {

/**
 * @brief pinned eBPF map 管理接口
 * @note 负责 pinned 目录的创建、释放与清理
 */
class PinnedMapIf : public log::Loggable<log::Id::ebpf> {
public:
  explicit PinnedMapIf();
  virtual ~PinnedMapIf();

  virtual bool init() = 0;
  virtual nlohmann::json getDebugStatus() = 0;

  void ensureBpffsMounted();
  void releaseBpffs();

  static void cleanupPinnedMaps();
};

constexpr std::array<std::string_view, HEBPF_PROG_ARRAY_COUNT> PROG_ARRAY_NAMES{
#define HEBPF_X_PA_NAME(hook, short_name) "hebpf_pa_" #short_name,
    HEBPF_PROG_ARRAY_HOOKS(HEBPF_X_PA_NAME)
#undef HEBPF_X_PA_NAME
};

static_assert(PROG_ARRAY_NAMES.size() == static_cast<size_t>(daemon::HookType::UNKNOWN),
              "PROG_ARRAY_NAMES size must match HookType count");

constexpr std::string_view MAP_NAME_ID_TO_INDEX{HEBPF_PROJECT "_idhash"};

/**
 * @brief 负责 pinned map 的打开与关闭
 *
 */
class PinnedMapBase : public PinnedMapIf {
public:
  explicit PinnedMapBase();
  virtual ~PinnedMapBase() = default;

  PinnedMapBase(const PinnedMapBase &other);
  PinnedMapBase &operator=(const PinnedMapBase &other);

  int getPinnedFd() const noexcept;
  std::string getPinnedPath() const;

  bool createPinnedInfo(std::string_view name, size_t map_size);

protected:
  virtual bpf_map_type getMapType() const = 0;
  virtual size_t getKeySize() const = 0;
  virtual size_t getValueSize() const = 0;

  std::atomic<bool> initialized_{false};

private:
  struct Resource {
    int fd_{FD_INVALID};
    std::string path_{};
    ~Resource(); // 析构时自动 close 和 unlink
  };

  std::string name_; // pinned map 名称
  std::shared_ptr<Resource> res_;
};

} // namespace ebpf
} // namespace hebpf
