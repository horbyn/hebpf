// clang-format off
#include "pinned_hash.h"
#include "src/common/assert.h"
#include "pinned_map_data.h"
// clang-format on

namespace hebpf {
namespace ebpf {

PinnedHash::PinnedHash(const PinnedHash &other)
    : PinnedMapBase{other}, cached_{other.cached_}, undo_{other.undo_},
      cached_before_{other.cached_before_} {}

PinnedHash &PinnedHash::operator=(const PinnedHash &other) {
  if (this != &other) {
    PinnedMapBase::operator=(other);
    cached_ = other.cached_;
    undo_ = other.undo_;
    cached_before_ = other.cached_before_;
  }
  return *this;
}

/**
 * @brief 初始化公共 map，若已存在则打开，否则创建并 pin
 * @note 会创建多个 pinned map，只要有一个失败就全部失败
 *
 * @return true 成功，false 失败
 */
bool PinnedHash::init() {
  if (initialized_.load()) {
    return true;
  }

  if (!createPinnedInfo(MAP_NAME_ID_TO_INDEX, MAX_CHAIN_PROGS)) {
    return false;
  }

  initialized_.store(true);
  return true;
}

/**
 * @brief 获取 pinned eBPF map 的数据信息对接 Debug 服务器
 *
 * @return nlohmann::json JSON 对象
 */
nlohmann::json PinnedHash::getDebugStatus() {
  std::vector<EbpfHash> result{};

  auto hash_fd = getPinnedFd();
  ASSERT(hash_fd >= 0);

  __u64 key64{}, next_key64{};
  std::vector<EbpfHashElem> hash{};
  while (bpf_map_get_next_key(hash_fd, &key64, &next_key64) == 0) {
    __u32 index{};
    if (bpf_map_lookup_elem(hash_fd, &next_key64, &index) == 0) {
      hash.push_back(EbpfHashElem{fmt::format("{:#x}", next_key64), index});
    }
    key64 = next_key64;
  } // end while(hash)

  result.emplace_back(getPinnedPath(), hash);

  return result;
}

/**
 * @brief 更新 map 元素
 * @note 失败时不会自动清理已写入的部分，由调用方通过 rollbackTx() 撤销
 *
 * @param hook_key 键
 * @param start_index 起始索引
 * @param progs 程序数组
 * @return true 成功；false 任一元素写入失败
 */
bool PinnedHash::updateMapElem(const daemon::HookKey &hook_key, int start_index,
                               const daemon::ProgList &progs) {
  if (!initialized_.load()) {
    LOG(error, "Object not initialized");
    return false;
  }

  ASSERT(start_index >= 0);
  if (start_index >= MAX_CHAIN_PROGS) {
    LOG(warn, "{} programs exceeded", MAX_CHAIN_PROGS);
    return false;
  }

  int hash_fd = getPinnedFd();
  auto index = start_index;

  for (const auto &prog : progs) {
    ASSERT(prog != nullptr);

    auto prog_id = prog->getProgId();
    __u64 key = CHAIN_KEY(hook_key.hook, hook_key.hook_id, prog_id);

    // 先记录旧值，写入失败时才能精确回退
    __u32 old_value{};
    auto existed = (bpf_map_lookup_elem(hash_fd, &key, &old_value) == 0);
    undo_.push_back(UndoEntry{key, old_value, existed});

    auto ret = bpf_map_update_elem(hash_fd, &key, &index, BPF_ANY);
    if (ret != 0) {
      LOG(error, "Failed to update id_to_index for id {} -> index {} (code {}: {})", prog_id, index,
          -ret, strerror(-ret));
      return false;
    }

    LOG(debug, "Chain mapping: {{ prog_id:{}  hook_id:{}  hook_type:{}({}) }} -> {{ index:{} }}",
        prog_id, hook_key.hook_id, enumName(hook_key.hook), static_cast<int>(hook_key.hook), index);
    ++index;

  } // end for(progs)

  cached_[hook_key] = progs;

  return true;
}

/**
 * @brief 清理 pinned map
 * @param hook_key 键
 *
 * @return true 成功
 */
bool PinnedHash::cleanMap(daemon::HookKey hook_key) {
  int hash_fd = getPinnedFd();
  if (hash_fd == FD_INVALID) {
    LOG(error, "Cannot clean pinned map {} of id hash", enumName(hook_key.hook));
    return false;
  }

  auto iter = cached_.find(hook_key);
  if (iter == cached_.end()) {
    LOG(error, "Cannot clean pinned map {} of id hash, not found", enumName(hook_key.hook));
    return false;
  }

  std::vector<__u64> keys_to_del{};
  for (const auto &prog : iter->second) {
    __u64 key = CHAIN_KEY(hook_key.hook, hook_key.hook_id, prog->getProgId());
    keys_to_del.push_back(key);
  }

  __u64 key = 0;
  __u64 next_key{};
  while (bpf_map_get_next_key(hash_fd, &key, &next_key) == 0) {
    auto iter_find_vec = std::find_if(keys_to_del.begin(), keys_to_del.end(),
                                      [&next_key](const __u64 &k) { return k == next_key; });
    if (iter_find_vec != keys_to_del.end()) {
      // 仅删除这个 key 的 kv 对
      bpf_map_delete_elem(hash_fd, &next_key);
    }
    key = next_key;
  }
  cached_.erase(hook_key);
  return true;
}

/**
 * @brief 开始一次事务
 *
 */
void PinnedHash::beginTx() {
  undo_.clear();
  // 记录写入前的缓存，供 rollbackTx() 恢复
  cached_before_ = cached_;
}

/**
 * @brief 回滚本次事务
 *
 * @return true 全部恢复成功
 */
bool PinnedHash::rollbackTx() {
  auto hash_fd = getPinnedFd();
  auto result = true;

  for (auto iter = undo_.rbegin(); iter != undo_.rend(); ++iter) {
    if (iter->existed) {
      // 写入前存在的键写回旧值
      if (bpf_map_update_elem(hash_fd, &iter->key, &iter->value, BPF_ANY) != 0) {
        LOG(error, "Failed to restore id_to_index for key {:#x}", iter->key);
        result = false;
      }
    } else if (bpf_map_delete_elem(hash_fd, &iter->key) != 0) {
      // 写入前不存在的键删除，尝试删除本轮事务的更新，如果删除失败就不管了
      LOG(debug, "Nothing to delete for key {:#x} during rollback", iter->key);
    }
  } // end for(undo)

  undo_.clear();
  cached_ = cached_before_;
  cached_before_.clear();

  return result;
}

/**
 * @brief 提交本次事务
 *
 */
void PinnedHash::commitTx() {
  // 丢弃 undo 日志，保留 cached_
  undo_.clear();
  cached_before_.clear();
}

/**
 * @brief 获取 map 类型
 *
 * @return bpf_map_type 类型
 */
bpf_map_type PinnedHash::getMapType() const { return BPF_MAP_TYPE_HASH; }

/**
 * @brief 获取 key 大小
 *
 * @return size_t 大小
 */
size_t PinnedHash::getKeySize() const { return sizeof(__u64); }

/**
 * @brief 获取 value 大小
 *
 * @return size_t 大小
 */
size_t PinnedHash::getValueSize() const { return sizeof(__u32); }

} // namespace ebpf
} // namespace hebpf
