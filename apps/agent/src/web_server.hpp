#pragma once

#include <atomic>
#include <string>
#include <thread>

#include "config.hpp"
#include "store.hpp"

namespace tier::agent {

class WebServer {
 public:
  WebServer(const Config& config, Store& store);
  WebServer(const WebServer&) = delete;
  WebServer& operator=(const WebServer&) = delete;
  ~WebServer();

  bool start(std::string& error);
  void stop();

 private:
  void serve();

  const Config& config_;
  Store& store_;
  int listener_ = -1;
  std::string dashboard_config_;
  std::atomic<bool> stop_requested_{false};
  std::thread thread_;
};

}  // namespace tier::agent
