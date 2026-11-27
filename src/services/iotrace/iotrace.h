#pragma once

// clang-format off
#include <memory>
#include "src/ebpf/ebpf_if.h"
#include "src/ebpf/ringbuffer_if.h"
#include "src/services/iotrace/iotrace.skel.h"
#include "iotrace_comm.h"
// clang-format on

namespace hebpf {
namespace services {
namespace iotrace {

class Iotrace : public ebpf::EbpfSkelIf<iotrace_bpf> {
public:
  explicit Iotrace(std::unique_ptr<iotrace_bpf> skel = {});
  ~Iotrace();

  std::string getName() const override;
  void load() override;
  int getRunningFd(daemon::HookType hook_type) const override;
  nlohmann::json getPrometheusStatus() override;
  std::shared_ptr<QueueRaw> getQueue() override;
  [[nodiscard]] bool onConfigUpdate(const nlohmann::json &config) override;

private:
  std::shared_ptr<QueueIf<hebpf_io_event>> records_;
};

} // namespace iotrace
} // namespace services
} // namespace hebpf

extern "C" {
EXPORT std::unique_ptr<hebpf::ebpf::EbpfIf> create_service();
}
