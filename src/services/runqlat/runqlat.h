#pragma once

// clang-format off
#include <memory>
#include "src/ebpf/ebpf_if.h"
#include "src/ebpf/ringbuffer_if.h"
#include "src/services/runqlat/runqlat.skel.h"
#include "runqlat_comm.h"
// clang-format on

namespace hebpf {
namespace services {
namespace runqlat {

class Runqlat : public ebpf::EbpfSkelIf<runqlat_bpf> {
public:
  explicit Runqlat(std::unique_ptr<runqlat_bpf> skel = {});
  ~Runqlat();

  std::string getName() const override;
  void load() override;
  int getRunningFd(daemon::HookType hook_type) const override;
  nlohmann::json getPrometheusStatus() override;
  std::shared_ptr<QueueRaw> getQueue() override;
  [[nodiscard]] bool onConfigUpdate(const nlohmann::json &config) override;

private:
  static std::string formatLatencyNs(uint64_t ns);
  static std::string safeComm(const char (&comm)[MAX_PROG_NAME]);

  void updateClockOffset();
  std::string formatBeijingTime(uint64_t monotonic_ns) const;
  std::string formatMonotonicSec(uint64_t monotonic_ns) const;

  uint64_t clock_offset_ns_;
  std::shared_ptr<QueueIf<rq_event>> records_;
};

} // namespace runqlat
} // namespace services
} // namespace hebpf

extern "C" {
EXPORT std::unique_ptr<hebpf::ebpf::EbpfIf> create_service();
}
