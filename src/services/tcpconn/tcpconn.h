#pragma once

// clang-format off
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include "src/ebpf/ebpf_if.h"
#include "src/services/tcpconn/tcpconn.skel.h"
#include "tcpconn_comm.h"
// clang-format on

namespace hebpf {
namespace services {
namespace tcpconn {

class Tcpconn final : public ebpf::EbpfSkelIf<tcpconn_bpf> {
public:
  explicit Tcpconn(std::unique_ptr<tcpconn_bpf> skel = {});

  std::string getName() const override;
  int getRunningFd(daemon::HookType hook_type) const override;
  nlohmann::json getPrometheusStatus() override;
  [[nodiscard]] bool onConfigUpdate(const nlohmann::json &config) override;

private:
  std::map<std::uint32_t, tcpconn_counts_t> last_;

  int n_cpus_{0};
};

} // namespace tcpconn
} // namespace services
} // namespace hebpf

extern "C" {
EXPORT std::unique_ptr<hebpf::ebpf::EbpfIf> create_service();
}
