// clang-format off
#include "event.h"
#include "src/common/enum_name.hpp"
// clang-format on

namespace hebpf {
namespace event {

PipelineEvent::PipelineEvent(std::uint64_t revision, PipelinePhase phase, Stage stage,
                             const std::string &detail)
    : revision_{revision}, phase_{phase}, stage_{stage}, detail_{detail} {}

/**
 * @brief 获取版本
 *
 * @return std::uint64_t 版本号
 */
std::uint64_t PipelineEvent::getRevision() const noexcept { return revision_; }

/**
 * @brief 获取 pipeline 阶段
 *
 * @return PipelinePhase 阶段枚举值
 */
PipelinePhase PipelineEvent::getPhase() const noexcept { return phase_; }

/**
 * @brief 获取事务状态
 *
 * @return Stage 状态枚举值
 */
Stage PipelineEvent::getStage() const noexcept { return stage_; }

/**
 * @brief 获取上一次事务的详细信息
 *
 * @return std::string 详情
 */
std::string PipelineEvent::getDetail() const noexcept { return detail_; }

/**
 * @brief 序列化通知事件
 *
 * @param json JSON 对象
 * @param event 事件
 */
void to_json(nlohmann::json &json, const PipelineEvent &event) {
  json = nlohmann::json{{"revision", event.getRevision()},
                        {"phase", std::string{enumName(event.getPhase())}},
                        {"stage", event.getStage()},
                        {"detail", event.getDetail()}};
}

} // namespace event
} // namespace hebpf
