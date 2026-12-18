// clang-format off
#include "tx.h"
#include "src/common/enum_name.hpp"
// clang-format on

namespace hebpf {
namespace event {

/**
 * @brief 序列化阶段
 *
 * @param json JSON 对象
 * @param stage 阶段
 */
void to_json(nlohmann::json &json, Stage stage) { json = std::string{enumName(stage)}; }

/**
 * @brief 构造一次完整的事务
 * @note 事务一出生就处于 Region 阶段，阶段数据一次给齐；
 *       不允许在外部逐个成员赋值而暴露"半成品事务"
 */
Tx::Tx(std::uint64_t rev, daemon::Configs::EbpfMap cfg, std::shared_ptr<daemon::HookMap> hook_map,
       std::shared_ptr<std::vector<daemon::Diff>> diff_list, std::shared_ptr<ebpf::ServiceMap> svc)
    : revision{rev}, configs{std::move(cfg)}, map{std::move(hook_map)}, diff{std::move(diff_list)},
      services{std::move(svc)}, stage{Stage::Region} {}

/**
 * @brief 构造一次配置回放（回滚后重放 prog_array 专用）
 * @note 不需要原始配置和增量，只带已提交的目标表和当时的服务表
 */
Tx::Tx(std::uint64_t rev, std::shared_ptr<daemon::HookMap> hook_map,
       std::shared_ptr<ebpf::ServiceMap> svc)
    : revision{rev}, map{std::move(hook_map)}, services{std::move(svc)}, stage{Stage::ProgArray} {}

} // namespace event
} // namespace hebpf
