// clang-format off
#include "klog.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include "src/common/assert.h"
#include "src/common/exception.h"
#include "src/loki/loki_client.h"
#include "src/thread/thread.h"
// clang-format on

namespace hebpf {
namespace services {
namespace klog {

Klog::Klog(std::weak_ptr<io::IoIf> io_ctx, std::weak_ptr<QueueIf<struct log_event>> queue)
    : ioctx_{io_ctx}, queue_{queue} {}

Klog::~Klog() {}

/**
 * @brief 更新配置文件
 *
 * @param config 配置文件对象
 */
void Klog::update(const daemon::Configs &config) {
  bool enabled = config.getLokiEnabled();
  if (!enabled) {
    std::lock_guard<std::mutex> lock{mutex_};
    loki_client_.reset();
    return;
  }

  // 创建或重新创建客户端
  auto host = config.getLokiHost();
  auto port = config.getLokiPort();
  auto path = config.getLokiPath();
  if (host.empty() || path.empty()) {
    LOG(warn, "Loki enabled but URL is empty, disabling");
    return;
  }
  int batch_size = config.getLokiBatchSize();
  int flush_interval = config.getLokiFlushInterval();

  auto new_client =
      std::make_shared<loki::LokiClient>(ioctx_, host, port, path, batch_size, flush_interval);
  {
    std::lock_guard<std::mutex> lock{mutex_};
    loki_client_ = new_client;
  }
  LOG(info, "Loki client updated, host={}, port={}, path={}, batch={}, interval={}", host, port,
      path, batch_size, flush_interval);
}

/**
 * @brief 启动内核日志消费线程
 *
 * @return true 成功
 * @return false 失败
 */
bool Klog::start() {
  if (running_.exchange(true)) {
    return true;
  }

  auto thread = std::make_unique<thread::Thread>();
  if (thread == nullptr) {
    running_.store(false);
    return false;
  }
  thread->setName("klog-consumer");
  thread->start(std::bind(&Klog::run, this));
  thread_ = std::move(thread);

  LOG(info, "Kernel log consumer started");
  return true;
}

/**
 * @brief 停用内核日志消费线程
 *
 */
void Klog::stop() {
  if (!running_.exchange(false)) {
    return;
  }

  if (thread_ != nullptr && thread_->joinable()) {
    thread_->join();
    thread_.reset();
  }

  LOG(info, "Kernel log consumer stopped");
}

/**
 * @brief 启动线程
 *
 */
void Klog::run() {
  constexpr int sleep_time_sec = 1;

  try {
    while (running_.load()) {
      std::this_thread::sleep_for(std::chrono::seconds(sleep_time_sec));

      // 由于 klog 这个对象启动时只有当前这个线程访问 queue_，因此不需要 data race，不需要加锁
      auto queue = queue_.lock();
      if (queue == nullptr) {
        continue;
      }

      auto events = queue->drain();
      for (const auto &eve : events) {
        handle(eve);
      }

    } // end while()
  } catch (const except::Exception &exc) {
    LOG(error, "Kernel log consumer thread exception: {} with {}", exc.what(), exc.stackFrame());
  }
}

/**
 * @brief 消费单个日志消息
 *
 * @param event 日志事件
 * @return true 成功
 * @return false 失败
 */
bool Klog::handle(const log_event &event) {
  auto klevel = event.level;
  if (static_cast<uint32_t>(klevel) < static_cast<uint32_t>(getLevel())) {
    return false;
  }

  char formatted_msg[1024]{};
  int pos = 0;
  int arg_idx = 0;

  const size_t msg_len = std::min<size_t>(event.msg_len, MAX_LOG_MSG - 1);
  for (size_t i = 0; i < msg_len && pos < (int)sizeof(formatted_msg) - 1;) {
    char c = event.msg[i++];
    if (c != '%') {
      formatted_msg[pos++] = c;
      continue;
    }

    if (i >= msg_len) {
      break;
    }

    char spec = event.msg[i];
    if (spec == '%') {
      formatted_msg[pos++] = '%'; // 跳过 %
      continue;
    }

    // 支持原生格式化字符 d, u, x, X, p
    // 和 hebpf 扩展字符 P, A
    if (spec == 'd' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'p' || spec == 'P' ||
        spec == 'A') {
      if (arg_idx >= MAX_ARGS_CNT) {
        pos += snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "<missing>");
        ++i;
        continue;
      }
      uint64_t val = event.args[arg_idx++];

      int len = 0;
      switch (spec) {
      case 'd':
        len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "%lld", (long long)val);
        break;
      case 'u':
        len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "%llu",
                       (unsigned long long)val);
        break;
      case 'x':
        len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "%llx",
                       (unsigned long long)val);
        break;
      case 'X':
        len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "%llX",
                       (unsigned long long)val);
        break;
      case 'p':
        len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "%p",
                       (void *)(uintptr_t)val);
        break;
      case 'P': // 输出协议
        switch (val) {
        case IPPROTO_TCP:
          len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "TCP");
          break;
        case IPPROTO_UDP:
          len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "UDP");
          break;
        case IPPROTO_ICMP:
          len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "ICMP");
          break;
        default:
          len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "%ld", val);
          break;
        }
        break;
      case 'A': // 输出 IPv4 地址
        len = snprintf(formatted_msg + pos, sizeof(formatted_msg) - pos, "%s",
                       inet_ntoa((struct in_addr){static_cast<in_addr_t>(val)}));
        break;
      default:
        len = 0;
        break;
      } // end switch()
      if (len > 0) {
        pos += len;
      }
    } else {
      formatted_msg[pos++] = '%';
      formatted_msg[pos++] = spec;
    } // end if-else(解析格式化字符)

    ++i;
  } // end while()
  formatted_msg[pos] = '\0';

  // TODO: 这个 switch-case 写得很丑，要优化

  std::map<std::string, std::string> extra_labels{};
  std::string level_str{};
  const auto kernel_file =
      event.file_len > 0 ? std::string{event.file, event.file_len} : std::string{"kernel"};
  const spdlog::source_loc loc{kernel_file.c_str(), static_cast<int>(event.line), "ebpf"};
  switch (klevel) {
  case KLOG_LEVEL_TRACE:
    LOGAT(trace, loc, "{}", formatted_msg);
    level_str = "trace";
    break;
  case KLOG_LEVEL_DEBUG:
    LOGAT(debug, loc, "{}", formatted_msg);
    level_str = "debug";
    break;
  case KLOG_LEVEL_INFO:
    LOGAT(info, loc, "{}", formatted_msg);
    level_str = "info";
    break;
  case KLOG_LEVEL_WARN:
    LOGAT(warn, loc, "{}", formatted_msg);
    level_str = "warn";
    break;
  case KLOG_LEVEL_ERROR:
    LOGAT(error, loc, "{}", formatted_msg);
    level_str = "error";
    break;
  case KLOG_LEVEL_CRITICAL:
    LOGAT(critical, loc, "{}", formatted_msg);
    level_str = "critical";
    break;
  default:
    LOGAT(off, loc, "{}", formatted_msg);
    level_str = "unknown";
    break;
  }
  extra_labels["level"] = level_str;
  extra_labels["file"] = kernel_file;
  extra_labels["line"] = std::to_string(event.line);

  std::shared_ptr<loki::LokiClientIf> client{};
  {
    std::lock_guard<std::mutex> lock{mutex_};
    client = loki_client_;
  }
  if (client != nullptr) {
    // TODO: 直接在线程内进行会导致 HOL blocking
    client->push(formatted_msg, extra_labels);
  }

  return true;
}

} // namespace klog
} // namespace services
} // namespace hebpf
