// SPDX-License-Identifier: GPL-3.0-or-later
#include "runtime.hpp"

#include <filesystem>
#include <stdexcept>
#include <utility>

#include "log.hpp"
#include "store_system.hpp"

namespace sha::runtime {

namespace {
std::shared_ptr<store::SystemStore> open_system_store(const config::Config& config) {
    std::error_code error;
    std::filesystem::create_directories(config.server.data_dir, error);
    return store::open_sqlite_system_store(
        (std::filesystem::path(config.server.data_dir) / "system.db").string());
}
}  // namespace

Manager::Manager(std::string config_path)
    : path_(std::move(config_path)),
      service_(build(config::load_config(path_))) {}

Manager::Manager(std::shared_ptr<auth::Service> service) : service_(std::move(service)) {}

Manager::Manager(auth::Service& service)
    : service_(std::shared_ptr<auth::Service>(&service, [](auth::Service*) {})) {}

std::shared_ptr<auth::Service> Manager::service() const {
    std::lock_guard lock(mutex_);
    return service_;
}

std::shared_ptr<auth::Service> Manager::build(const config::Config& config) {
    log::configure(config.server.log_format == config::LogFormat::Json ? log::Format::Json
                                                                       : log::Format::Text);
    auto system = open_system_store(config);
    auto service = std::make_shared<auth::Service>(config, system);

    std::string ticket_error;
    if (!service->export_ticket_policies(&ticket_error)) {
        throw std::runtime_error("cannot export ticket policy: " + ticket_error);
    }
    return service;
}

bool Manager::reload(std::string* error) {
    if (path_.empty()) {
        if (error != nullptr) {
            *error = "this process was started without a config path";
        }
        return false;
    }

    std::shared_ptr<auth::Service> replacement;
    try {
        replacement = build(config::load_config(path_));
    } catch (const config::ConfigError& failure) {
        if (error != nullptr) {
            std::string joined;
            for (const auto& message : failure.messages()) {
                if (!joined.empty()) {
                    joined += "; ";
                }
                joined += message;
            }
            *error = joined;
        }
        log::write(log::Level::Warn, "configuration reload failed",
                   {{"error", error == nullptr ? std::string() : *error}});
        return false;
    } catch (const std::exception& failure) {
        if (error != nullptr) {
            *error = failure.what();
        }
        log::write(log::Level::Warn, "configuration reload failed",
                   {{"error", error == nullptr ? std::string() : *error}});
        return false;
    }

    std::lock_guard lock(mutex_);
    service_ = std::move(replacement);
    log::write(log::Level::Info, "configuration reloaded");
    return true;
}

void validate(const std::string& path) {
    (void)config::load_config(path);
}

}  // namespace sha::runtime
