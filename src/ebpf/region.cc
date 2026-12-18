// clang-format off
#include "region.h"
#include "ebpf_common.h"
#include "src/common/assert.h"
#include "src/common/common.h"
#include "src/common/enum_name.hpp"
// clang-format on

namespace hebpf {
namespace ebpf {

Region::Region() : regions_{std::make_shared<RegionMap>()} {}

/**
 * @brief 事务阶段 Region：为所有 hook 分配区段
 * @note 失败时整个事务回滚，由 undo() 释放本次已新建的区段
 *
 * @param tx 事务
 * @return true 全部成功；false 任一 hook 分配失败
 */
bool Region::apply(event::Tx &tx) {
  ASSERT(tx.map != nullptr);
  tx.regions = regions_;

  for (const auto &[hook_key, _] : *tx.map) {
    bool created = false;
    if (!allocateRegion(hook_key, created)) {
      tx.reason = fmt::format("region allocation failed for hook {}", enumName(hook_key.hook));
      LOG(error, "{}", tx.reason);
      return false;
    }
    if (created) {
      tx.new_regions.push_back(hook_key);
    }
  } // end for(tx.map)

  return true;
}

/**
 * @brief 撤销事务阶段 Region
 * @note 只释放本事务新建的区段，事务开始前就存在的区段保持不动
 *
 * @param tx 事务
 */
void Region::undo(event::Tx &tx) {
  std::lock_guard<std::mutex> lock{mutex_};

  for (const auto &hook_key : tx.new_regions) {
    regions_->erase(hook_key);
    LOG(debug, "Release region of hook {}", enumName(hook_key.hook));
  } // end for(new_regions)

  tx.new_regions.clear();
}

/**
 * @brief 更新调试接口配置
 *
 * @return nlohmann::json JSON 对象
 */
nlohmann::json Region::getDebugStatus() const {
  std::lock_guard<std::mutex> lock{mutex_};
  return (*regions_);
}

/**
 * @brief 设置 hook id 对应的区域
 *
 * @param hook_key 键
 * @param created 是否新建（返回值）
 * @note 同一绑定类型下可能拥有多种分类，通过 id 来区分
 * @note （如果绑定类型为系统 hook 如 kprobe、tracepoint 等则 id 为零；
 * 如果绑定类型为 NIC hook 如 XDP、TC 等则 id 为 NIC 索引）
 *
 * @return true 分配成功
 * @return false 分配失败
 */
bool Region::allocateRegion(const daemon::HookKey &hook_key, bool &created) {
  std::lock_guard<std::mutex> lock{mutex_};
  created = false;

  auto iter = (*regions_).find(hook_key);
  if (iter != (*regions_).end()) {
    return true;
  }

  auto hook_type = hook_key.hook;
  int next_start = 0;

  if (regions_->empty()) {
    next_start = 0;
  } else {
    next_start = (*regions_).begin()->second + MAX_PER_HOOK_PROGS;
    for (const auto &[_, index] : (*regions_)) {
      if (next_start <= index) {
        next_start = index + MAX_PER_HOOK_PROGS;
      }
    }
  }

  if (next_start + MAX_PER_HOOK_PROGS > MAX_CHAIN_PROGS) {
    LOG(error, "No space in prog_array for hook {}", enumName(hook_type));
    return false;
  }

  (*regions_)[hook_key] = next_start;
  created = true;

  LOG(debug, "Allocating region, base {} for hook {}", next_start, enumName(hook_type));
  return true;
}

} // namespace ebpf
} // namespace hebpf
