// clang-format off
#include <csignal>
#include <chrono>
#include <exception>
#include <fstream>
#include <iostream>
#include <thread>
#include "nlohmann/json.hpp"
#include "src/cmdline/cmdline.h"
#include "src/common/enum_name.hpp"
#include "src/common/exception.h"
#include "src/daemon/configs.hpp"
#include "src/daemon/config_manager.h"
#include "src/daemon/config_watcher.h"
#include "src/daemon/daemon.h"
#include "src/data/queue.h"
#include "src/debug_server/debug_server.h"
#include "src/ebpf/config_map.h"
#include "src/ebpf/ebpf_manager.h"
#include "src/event/event_bus.h"
#include "src/inotify/inotify_manager.h"
#include "src/io/executor.h"
#include "src/io/io.h"
#include "src/monitor/monitor.h"
#include "src/monitor/monitor_factory.h"
#include "src/monitor/monitor_subscriber.h"
#include "src/services/klog/klog.h"
#include "src/signal/signal.h"
#include "hebpf_version.h"
// clang-format on

/**
 * @brief 获取空配置
 */
void generateEmptyConfigFile() {
  using namespace hebpf;

  daemon::Configs::EbpfMap ebpfs{};
  ebpfs.emplace("example",
                std::make_shared<daemon::ConfigEbpf>("/path/to/libhebpf_xx.so",
                                                     "/path/to/config.json", -1, 0, 0, "example"));
  daemon::Configs config{};
  config.setEbpfs(ebpfs);

  YAML::Emitter out{};
  out << YAML::BeginMap;

  out << YAML::Key << daemon::CONFIGS_PROMETHEUS << YAML::Value << YAML::BeginMap;
  out << YAML::Key << daemon::CONFIGS_ENABLED << YAML::Value << config.getPrometheusEnabled();
  out << YAML::Key << daemon::CONFIGS_PROM_LISTEN << YAML::Value << config.getPrometheusListen();
  out << YAML::EndMap;

  out << YAML::Key << daemon::CONFIGS_DEBUG_SERVER << YAML::Value << YAML::BeginMap;
  out << YAML::Key << daemon::CONFIGS_ENABLED << YAML::Value << config.getDebugServerEnabled();
  out << YAML::Key << daemon::CONFIGS_DBGSERV_ADDR << YAML::Value << config.getDebugServerAddr();
  out << YAML::Key << daemon::CONFIGS_DBGSERV_PORT << YAML::Value << config.getDebugServerPort();
  out << YAML::EndMap;

  out << YAML::Key << daemon::CONFIGS_LOKI << YAML::Value << YAML::BeginMap;
  out << YAML::Key << daemon::CONFIGS_LOKI_ENABLED << YAML::Value << config.getLokiEnabled();
  out << YAML::Key << daemon::CONFIGS_LOKI_HOST << YAML::Value << config.getLokiHost();
  out << YAML::Key << daemon::CONFIGS_LOKI_PORT << YAML::Value << config.getLokiPort();
  out << YAML::Key << daemon::CONFIGS_LOKI_PATH << YAML::Value << config.getLokiPath();
  out << YAML::Key << daemon::CONFIGS_LOKI_BATCH_SIZE << YAML::Value << config.getLokiBatchSize();
  out << YAML::Key << daemon::CONFIGS_LOKI_FLUSH_INTERVAL << YAML::Value
      << config.getLokiFlushInterval();
  out << YAML::EndMap;

  out << YAML::Newline;
  out << YAML::Comment("以下是 eBPF 程序配置");
  out << YAML::Newline;

  auto ebpf_vec = config.getEbpfs();
  if (!ebpf_vec.empty()) {
    YAML::Node node{};
    for (const auto &[name, ptr] : ebpf_vec) {
      node[name] = *ptr;
    }
    out << YAML::Key << daemon::CONFIGS_EBPFSO << YAML::Value << node;
  }
  out << YAML::EndMap;

  auto configfile = std::string{daemon::CONFIGS_DEFAULT};
  std::ofstream fout{configfile};
  if (!fout) {
    std::cerr << "Cannot create config file\n";
    return;
  }
  fout << out.c_str();
  fout.close();

  std::cout << "Configuration " << daemon::CONFIGS_DEFAULT << " generated in current directory\n";
}

int main(int argc, char **argv) {
  using namespace hebpf;

  try {

    auto &signal = hebpf::signal::Signal::instance();
    signal.registerSignal(SIGINT, signal::Signal::commonSignalHandler);
    signal.registerSignal(SIGTERM, signal::Signal::commonSignalHandler);
    signal.registerSignal(SIGSEGV, signal::Signal::crashSignalHandler);

    cmdline::Cmdline cmd_parser{};
    auto [cmd_config, should_continue] = cmd_parser.parse(argc, argv);
    if (!should_continue) {
      std::cerr << "[error] Configuration parsing failed\n";
      return EXIT_FAILURE;
    }
    if (cmd_config.help_) {
      return EXIT_SUCCESS;
    }

    if (cmd_config.gen_empty_) {
      generateEmptyConfigFile();
      return EXIT_SUCCESS;
    }

    log::LogConfig log_conf{};
    log_conf.setStdout(true);
    log_conf.setLogFile(cmd_config.log_);
    log_conf.setLevel(cmd_config.loglevel_);
    GLOBAL_LOG(info, "Launch " HEBPF_PROJECT " v" HEBPF_VERSION);
    GLOBAL_LOG(info, "Log level: {}", enumName(log_conf.getLevel()));

    auto io_ctx = std::make_shared<io::Io>();
    auto inotify = std::make_shared<inotify::InotifyManager>();
    inotify->initManager(io_ctx);

    auto executor = std::make_shared<io::Executor>();
    if (executor == nullptr) {
      throw EXCEPT("Failed to create pipeline executor");
    }

    auto event_bus = std::make_shared<event::EventBus>();
    if (event_bus == nullptr) {
      throw EXCEPT("Failed to create event bus");
    }

    auto pinned_ringbuf = std::make_shared<ebpf::RingBufferMap>(RINGBUF_NAME, RINGBUF_SIZE, io_ctx);
    if (pinned_ringbuf == nullptr) {
      throw EXCEPT("Failed to create pinned ringbuf manager");
    }
    pinned_ringbuf->init();

    auto ebpf_manager = std::make_shared<ebpf::EbpfManager>();
    if (!ebpf_manager->setIoContext(io_ctx)) {
      throw EXCEPT("Failed to setup io context");
    }
    if (!ebpf_manager->setInotifyManager(inotify)) {
      throw EXCEPT("Failed to setup inotify manager");
    }
    if (!ebpf_manager->setPinnedMap(pinned_ringbuf)) {
      throw EXCEPT("Failed to setup pinned ringbuf manager");
    }
    auto daemon = std::make_shared<daemon::Daemon>(
        std::make_shared<daemon::ConfigManager>(), std::make_shared<ebpf::Region>(), ebpf_manager,
        std::make_shared<ebpf::PinnedMapManager>(), executor, event_bus);
    auto watcher = std::make_shared<daemon::ConfigWatcher>(inotify);
    watcher->setExecutor(executor);
    watcher->attach(daemon);

    auto queue = std::make_shared<Queue<nlohmann::json>>();
    if (queue == nullptr) {
      throw EXCEPT("Failed to setup status queue");
    }

    daemon::Configs configs = std::move(cmd_config.config_);
    auto monitor =
        std::make_shared<monitor::MonitorSubscriber>(std::make_unique<monitor::MonitorFactory>());
    watcher->attach(monitor);
    monitor->setQueue(queue);
    if (configs.getPrometheusEnabled()) {
      monitor->run(configs.getPrometheusListen());
    }

    auto http_debug = std::make_shared<debug_server::DebugServer>(io_ctx);
    watcher->attach(http_debug);
    http_debug->attach(daemon);
    http_debug->attach(event_bus);
    if (configs.getDebugServerEnabled()) {
      http_debug->start(configs.getDebugServerAddr(), configs.getDebugServerPort());
    }

    auto kconfig = ebpf::ConfigMap{ebpf::KCONFIG_MAP, MAX_CONFIG_ENTRIES};
    if (!kconfig.init()) {
      throw EXCEPT("Failed to initialize kernel config map");
    }
    // TODO: 日志等级转换不能直接强制转换
    kconfig.setConfig(CONFIG_IDX_KLOG, static_cast<__u64>(configs.getLevel()));

    auto klog_queue = std::make_shared<Queue<struct log_event>>(MAX_QUEUE_SIZE, RINGBUFF_KLOG);
    klog_queue->start();
    if (!pinned_ringbuf->registerQueue(klog_queue)) {
      throw EXCEPT("Failed to register kernel log queue");
    }

    auto klog = std::make_shared<services::klog::Klog>(io_ctx, klog_queue);
    klog->start();
    watcher->attach(klog);

    watcher->startWatching(cmd_config.config_path_); // 开始初始化配置并启动 eBPF 程序
    daemon->setStatusQueue(queue);
    daemon->run();

    // 主循环
    while (!signal.shouldStop()) {
      std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    if (http_debug != nullptr) {
      http_debug->detach(daemon);
      http_debug->stop();
    }

    klog_queue->stop();
    pinned_ringbuf->unregisterQueue(klog_queue->getType());
    klog->stop();
    daemon->stop();
    inotify->destroyManager();
    if (monitor != nullptr) {
      monitor->stop();
    }

    GLOBAL_LOG(info, "Shutting down");
  } catch (const hebpf::except::Exception &exc) {
    std::cerr << "[error]: " << exc.what() << "\n"
              << "[stack frame]:" << "\n"
              << exc.stackFrame() << "\n";
    return EXIT_FAILURE;
  } catch (const std::exception &exc) {
    std::cerr << "[error] " << exc.what() << "\n";
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}
