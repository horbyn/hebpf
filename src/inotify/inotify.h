#pragma once

// clang-format off
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include "src/log/logger.h"
#include "inotify_if.h"
#include "src/fd/fd_if.h"
// clang-format on

namespace hebpf {
namespace inotify {

class Inotify : public InotifyIf, public log::Loggable<log::Id::inotify> {
public:
  explicit Inotify(std::unique_ptr<FdIf> fd = {});

  int addWatch(std::string_view path, uint32_t mask) override;
  bool removeWatch(int watch_fd) override;
  void setInotifyCb(InotifyCb cb) override;
  void processInotify(const char *buffer, size_t length) override;
  int getFd() const noexcept override;

private:
  std::string resolvePath(int wd, std::string_view name);
  void forgetWatch(int wd);

  std::unique_ptr<FdIf> fd_;
  InotifyCb cb_;
  std::mutex mutex_{};                                // 保护 watch_dirs_
  std::unordered_map<int, std::string> watch_dirs_{}; // watch 描述符 -> 被监控目录
};

} // namespace inotify
} // namespace hebpf
