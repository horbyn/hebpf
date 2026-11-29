// clang-format off
#include "pinned_prog_array.h"
#include "src/common/assert.h"
#include "pinned_map_data.h"
// clang-format on

namespace hebpf {
namespace ebpf {

/**
 * @brief 初始化每个 HookType 对应的 prog array，若已存在则打开，否则创建并 pin
 * @note 会创建多个 pinned map，只要有一个失败就全部失败
 *
 * @return true 成功，false 失败
 */
bool PinnedProgArray::init() {
  if (initialized_.load()) {
    return true;
  }

#define HEBPF_X_INIT(hook, short_name)                                                             \
  do {                                                                                             \
    constexpr size_t index = static_cast<size_t>(daemon::HookType::hook);                          \
    maps_[index] = std::make_unique<Map>();                                                        \
    if (maps_[index] == nullptr ||                                                                 \
        !maps_[index]->createPinnedInfo("hebpf_pa_" #short_name, MAX_CHAIN_PROGS)) {               \
      return false;                                                                                \
    }                                                                                              \
  } while (0);

  HEBPF_PROG_ARRAY_HOOKS(HEBPF_X_INIT)

#undef HEBPF_X_INIT

  initialized_.store(true);
  return true;
}

/**
 * @brief 获取 pinned eBPF map 的数据信息对接 Debug 服务器
 *
 * @return nlohmann::json JSON 对象
 */
nlohmann::json PinnedProgArray::getDebugStatus() {
  std::vector<EbpfArray> result{};

  for (const auto &map : maps_) {
    if (map == nullptr) {
      continue;
    }

    auto array_fd = map->getPinnedFd();
    std::vector<uint32_t> array{};
    for (__u32 key = 0; key < MAX_CHAIN_PROGS; ++key) {
      __u32 index{};
      if (bpf_map_lookup_elem(array_fd, &key, &index) == 0 && index != 0) {
        array.push_back(index);
      }
    } // end for(array)

    result.emplace_back(map->getPinnedPath(), array);
  }

  return result;
}

/**
 * @brief 更新 pinned map
 *
 * @param map 程序数组（原地修改）
 * @param hash_obj 哈希表对象
 * @param service_map 服务对象列表
 * @return true 全部成功
 * @return false 部分失败
 */
bool PinnedProgArray::updateMap(daemon::HookMap &map, const PinnedHash *hash_obj,
                                std::shared_ptr<ServiceMap> service_map) {
  if (!initialized_.load()) {
    map.clear(); // 全部删除
    LOG(error, "Object not initialized");
    return false;
  }
  if (service_map == nullptr) {
    map.clear(); // 全部删除
    LOG(error, "No services running");
    return false;
  }

  auto result = true; // 假设全部成功
  for (auto iter = map.begin(); iter != map.end();) {
    auto hash_fd = hash_obj->getPinnedFd();
    const auto &hook_key = iter->first;
    auto &prog_list = iter->second;

    for (auto iter_prog = prog_list.begin(); iter_prog != prog_list.end();) {
      auto prog = *iter_prog;
      auto running_fd = getServiceFd(service_map, hook_key, prog->getName());
      if (!updateMapElem(hook_key, prog, hash_fd, running_fd)) {
        iter_prog = prog_list.erase(iter_prog);
        result = false; // 部分失败
      } else {
        ++iter_prog;
      }
    } // end for(prog list)

    if (prog_list.empty()) {
      iter = map.erase(iter);
    } else {
      ++iter;
    }

  } // end for(map)

  return result;
}

/**
 * @brief 初始化，嵌套 Map 不实现
 */
bool PinnedProgArray::Map::init() { return true; }

/**
 * @brief 获取调试信息，嵌套 Map 不实现
 */
nlohmann::json PinnedProgArray::Map::getDebugStatus() { return nlohmann::json::object(); }

/**
 * @brief 获取 prog array 的 map 类型
 */
bpf_map_type PinnedProgArray::Map::getMapType() const { return BPF_MAP_TYPE_PROG_ARRAY; }

/**
 * @brief 获取 prog array 的 key 大小
 */
size_t PinnedProgArray::Map::getKeySize() const { return sizeof(__u32); }

/**
 * @brief 获取 prog array 的 value 大小
 */
size_t PinnedProgArray::Map::getValueSize() const { return sizeof(__u32); }

/**
 * @brief 根据 hook 类型获取对应的 prog array fd
 *
 * @param hook hook 类型
 * @return int prog array fd，出错返回 FD_INVALID
 */
int PinnedProgArray::getArrayFd(daemon::HookType hook) const {
  const auto index = static_cast<size_t>(HOOK_TYPE_VAL(hook));
  if (index >= maps_.size() || maps_[index] == nullptr) {
    return FD_INVALID;
  }
  return maps_[index]->getPinnedFd();
}

/**
 * @brief 获取 eBPF 程序运行时 fd
 *
 * @param service_map 服务列表
 * @param hook_key 服务的键
 * @param name 服务名称
 * @return int 运行时 fd，出错返回 FD_INVALID
 */
int PinnedProgArray::getServiceFd(std::shared_ptr<ServiceMap> service_map,
                                  const daemon::HookKey &hook_key, std::string_view name) const {
  int service_fd = FD_INVALID;
  ASSERT(service_map != nullptr);

  // TODO: service_map 是共享的，有 data race 风险，但目前是同步模型，暂时不会有问题
  auto iter = service_map->find(ServiceKey{hook_key, std::string{name}});
  if (iter != service_map->end()) {
    service_fd = iter->second.instance->getRunningFd(hook_key.hook);
  }
  return service_fd;
}

/**
 * @brief 更新 map 元素
 *
 * @param hook_key 键
 * @param prog 程序
 * @param hash_fd 哈希表 fd
 * @param prog_running_fd 运行时服务 fd
 * @return true 成功
 * @return false 失败
 */
bool PinnedProgArray::updateMapElem(const daemon::HookKey &hook_key,
                                    const daemon::ConfigEbpfPtr &prog, int hash_fd,
                                    int prog_running_fd) {

  if (hook_key.hook == daemon::HookType::UNKNOWN) {
    return false;
  }
  if (prog == nullptr) {
    return false;
  }
  if (hash_fd <= 0) {
    return false;
  }
  if (prog_running_fd <= 0) {
    return false;
  }

  int array_fd = getArrayFd(hook_key.hook);
  if (array_fd == FD_INVALID) {
    return false;
  }

  auto prog_id = prog->getProgId();
  __u32 index{};
  __u64 key = CHAIN_KEY(hook_key.hook, hook_key.hook_id, prog_id);
  if (bpf_map_lookup_elem(hash_fd, &key, &index) != 0) {
    LOG(warn, "Program '{}' (prog_id {}) not in current chain, cannot insert", prog->getName(),
        prog_id);
    return false;
  }

  // 注意：即使写入 prog_fd（比如 1），但 bpftool map dump 的时候可能不是这个值
  //       原因是 eBPF 机制会找到这个 fd 对应的 eBPF 程序的程序 ID
  //       这个程序 ID 就是 bpftool prog show <PROG> 看到的 prog_id
  auto ret = bpf_map_update_elem(array_fd, &index, &prog_running_fd, BPF_ANY);
  if (ret != 0) {
    LOG(error, "Failed to insert prog fd into prog_array at index {} (code {}: {})", index, -ret,
        strerror(-ret));
    return false;
  }

  LOG(info, "Inserted prog '{}' (prog_id {}) at index {}, value (program fd {})", prog->getName(),
      prog_id, index, prog_running_fd);
  return true;
}

} // namespace ebpf
} // namespace hebpf
