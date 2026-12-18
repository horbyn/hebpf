#pragma once

// clang-format off
#include <cstdint>
#include <string>
#include <string_view>
#include "nlohmann/json.hpp"
#include "tx.h"
// clang-format on

namespace hebpf {
namespace event {

/**
 * @brief 通知事件的基类
 */
class EventIf {
public:
  explicit EventIf() = default;
  virtual ~EventIf() = default;
};

/**
 * @brief 事务的阶段变化
 */
enum class PipelinePhase : std::uint8_t {
  Started,    // 事务开始
  StageDone,  // 某个阶段成功
  Committed,  // 事务提交
  RolledBack, // 事务回滚
};

/**
 * @brief 配置事务的通知事件
 */
class PipelineEvent final : public EventIf {
public:
  PipelineEvent(std::uint64_t revision, PipelinePhase phase, Stage stage,
                const std::string &detail);

  std::uint64_t getRevision() const noexcept;
  PipelinePhase getPhase() const noexcept;
  Stage getStage() const noexcept;
  std::string getDetail() const noexcept;

private:
  std::uint64_t revision_;
  PipelinePhase phase_;
  Stage stage_;
  std::string detail_;
};

void to_json(nlohmann::json &json, const PipelineEvent &event);

} // namespace event
} // namespace hebpf
