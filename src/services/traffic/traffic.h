#pragma once

// clang-format off
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include "src/ebpf/ebpf_if.h"
#include "src/services/traffic/traffic.skel.h"
#include "traffic_comm.h"
// clang-format on

namespace hebpf {
namespace services {
namespace traffic {

class Traffic final : public ebpf::EbpfSkelIf<traffic_bpf> {
public:
  explicit Traffic(std::unique_ptr<traffic_bpf> skel = {});

  std::string getName() const override;
  int getRunningFd(daemon::HookType hook_type) const override;
  nlohmann::json getPrometheusStatus() override;
  [[nodiscard]] bool onConfigUpdate(const nlohmann::json &config) override;

private:
  std::map<std::uint32_t, traffic_counts_t> last_;

  int n_cpus_{0};
};

} // namespace traffic
} // namespace services
} // namespace hebpf

extern "C" {
EXPORT std::unique_ptr<hebpf::ebpf::EbpfIf> create_service();
}
