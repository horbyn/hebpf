// clang-format off
#include "pinned_map_manager.h"
#include "src/common/assert.h"
#include "src/common/common.h"
#include "src/common/enum_name.hpp"
#include "src/common/exception.h"
// clang-format on

namespace hebpf {
namespace ebpf {

PinnedMapManager::PinnedMapManager()
    : pinned_hash_{std::make_unique<PinnedHash>()},
      pinned_prog_array_{std::make_unique<PinnedProgArray>()} {
  if (pinned_hash_ == nullptr || pinned_prog_array_ == nullptr) {
    throw EXCEPT("pinned map manager init failed");
  }
  if (!pinned_hash_->init()) {
    throw EXCEPT("pinned hash map init failed");
  }
  if (!pinned_prog_array_->init()) {
    throw EXCEPT("pinned prog array map init failed");
  }
}

/**
 * @brief 事务阶段 Hash：写入 id -> index 哈希表
 * @note 写入前会开启撤销日志，失败由 undoHash() 精确回滚
 *
 * @param tx 事务
 * @return true 全部成功；false 任一 hook 写入失败
 */
bool PinnedMapManager::applyHash(event::Tx &tx) {
  ASSERT(pinned_hash_ != nullptr);
  ASSERT(tx.map != nullptr);
  ASSERT(tx.regions != nullptr);

  pinned_hash_->beginTx();

  for (const auto &[hook_key, prog_list] : *tx.map) {
    auto start_index = getStartIndex(*tx.regions, hook_key);
    if (start_index < 0) {
      tx.reason = fmt::format("region of hook {} is missing", enumName(hook_key.hook));
      LOG(error, "{}", tx.reason);
      return false;
    }

    if (!pinned_hash_->updateMapElem(hook_key, start_index, prog_list)) {
      tx.reason = fmt::format("failed to update id hash for hook {}", enumName(hook_key.hook));
      LOG(error, "{}", tx.reason);
      return false;
    }
  } // end for(tx.map)

  LOG(info, "Update IDHASH map: {} hook(s)", tx.map->size());
  return true;
}

/**
 * @brief 事务阶段 ProgArray：填充尾调用程序数组
 *
 * @param tx 事务
 * @return true 全部成功；false 存在无法插入的程序
 */
bool PinnedMapManager::applyProgArray(event::Tx &tx) {
  ASSERT(pinned_hash_ != nullptr);
  ASSERT(pinned_prog_array_ != nullptr);
  ASSERT(tx.map != nullptr);

  if (!pinned_prog_array_->updateMap(*tx.map, pinned_hash_.get(), tx.services)) {
    tx.reason = "failed to fill prog array";
    LOG(error, "{}", tx.reason);
    return false;
  }

  return true;
}

/**
 * @brief 撤销事务阶段 Hash
 *
 * @note prog_array 的索引值是普通数据，可以原样写回，因此可以精确回滚
 */
void PinnedMapManager::undoHash() {
  if (pinned_hash_ == nullptr) {
    return;
  }
  if (!pinned_hash_->rollbackTx()) {
    LOG(error, "Rollback of id hash map reported errors");
  }
}

/**
 * @brief 提交事务阶段 Hash
 *
 * @note 丢弃撤销日志，保留已写入的缓存
 */
void PinnedMapManager::commitHash() {
  if (pinned_hash_ == nullptr) {
    return;
  }
  pinned_hash_->commitTx();
}

/**
 * @brief 更新调试接口配置
 *
 * @return nlohmann::json JSON 对象
 */
nlohmann::json PinnedMapManager::getDebugStatus() const {
  ASSERT(pinned_hash_ != nullptr);
  ASSERT(pinned_prog_array_ != nullptr);

  return nlohmann::json{{JKEY_KERN_HASH, pinned_hash_->getDebugStatus()},
                        {JKEY_KERN_PRGOARR, pinned_prog_array_->getDebugStatus()}};
}

/**
 * @brief 获取 region 的起始索引
 *
 * @param region RegionMap 对象
 * @param hook_key 键
 * @return int 起始索引，出错返回 -1
 */
int PinnedMapManager::getStartIndex(const RegionMap &region,
                                    const daemon::HookKey &hook_key) const {
  auto iter = region.find(hook_key);
  if (iter == region.end()) {
    return -1;
  }
  return iter->second;
}

} // namespace ebpf
} // namespace hebpf
