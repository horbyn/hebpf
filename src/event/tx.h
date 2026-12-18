#pragma once

// clang-format off
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "nlohmann/json.hpp"
#include "src/daemon/hooks.h"
#include "src/ebpf/region_map.h"
#include "src/ebpf/service_map.h"
// clang-format on

namespace hebpf {
namespace event {

/**
 * @brief 配置事务的阶段
 *
 * @note 枚举顺序即执行顺序，Commit 是唯一的提交点
 * @note Region -> Hash -> Ebpf -> ProgArray -> Commit 构成一条 saga
 */
enum class Stage : std::uint8_t {
  Idle,      // 尚未开始
  Region,    // 为每个 hook 分配 prog_array 区段（内核态 map 的用户态缓存）
  Hash,      // 写入 id -> index 哈希表（尾调用 next 记录）
  Ebpf,      // 加载/卸载 eBPF 程序（热更新）
  ProgArray, // 填充尾调用程序数组
  Commit,    // 提交：缓存本次配置
  Done,      // 全部完成
};
void to_json(nlohmann::json &json, Stage stage);

/**
 * @brief 一次配置更新对应的事务
 *
 * @note 只在 pipeline 线程内访问，因此不需要任何锁
 */
struct Tx {
  Tx(std::uint64_t rev, daemon::Configs::EbpfMap cfg, std::shared_ptr<daemon::HookMap> hook_map,
     std::shared_ptr<std::vector<daemon::Diff>> diff_list, std::shared_ptr<ebpf::ServiceMap> svc);
  Tx(std::uint64_t rev, std::shared_ptr<daemon::HookMap> hook_map,
     std::shared_ptr<ebpf::ServiceMap> svc);

  std::uint64_t revision{0};                         // 配置版本号，单调递增
  daemon::Configs::EbpfMap configs{};                // 本次下发的原始配置
  std::shared_ptr<daemon::HookMap> map{};            // 目标态（由 ConfigManager 转换得到）
  std::shared_ptr<std::vector<daemon::Diff>> diff{}; // 目标态与已提交态的差异
  std::shared_ptr<ebpf::RegionMap> regions{};        // 区段表
  std::shared_ptr<ebpf::ServiceMap> services{};      // 服务表
  std::vector<daemon::HookKey> new_regions{};        // 本事务新建的区段，Region 阶段 undo 用
  Stage stage{Stage::Idle};                          // 当前阶段
  std::vector<Stage> done{};                         // undo 栈：入栈成功阶段，失败时出栈回滚
  std::string reason{};                              // 失败原因
};

} // namespace event
} // namespace hebpf
