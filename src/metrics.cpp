// SPDX-License-Identifier: GPL-3.0-or-later
#include "metrics.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <sstream>

namespace sha::metrics {

namespace {

struct Counters {
    std::atomic<std::uint64_t> http_2xx{0};
    std::atomic<std::uint64_t> http_3xx{0};
    std::atomic<std::uint64_t> http_4xx{0};
    std::atomic<std::uint64_t> http_5xx{0};
    std::atomic<std::uint64_t> http_other{0};

    std::atomic<std::uint64_t> authz_allow{0};
    std::atomic<std::uint64_t> authz_login_required{0};
    std::atomic<std::uint64_t> authz_forbidden{0};
    std::atomic<std::uint64_t> authz_rate_limited{0};
    std::atomic<std::uint64_t> authz_bad_request{0};

    std::atomic<std::uint64_t> login_ok{0};
    std::atomic<std::uint64_t> login_failed{0};
    std::atomic<std::uint64_t> step_up_ok{0};
    std::atomic<std::uint64_t> step_up_failed{0};
    std::atomic<std::uint64_t> oauth_start{0};
    std::atomic<std::uint64_t> oauth_ok{0};
    std::atomic<std::uint64_t> oauth_failed{0};
    std::atomic<std::uint64_t> sessions_created{0};
    std::atomic<std::uint64_t> sessions_revoked{0};
};

Counters& counters() {
    static Counters instance;
    return instance;
}

const auto process_start = std::chrono::steady_clock::now();

void write_counter(std::ostringstream& out, const char* name, const char* help,
                   std::uint64_t value) {
    out << "# HELP " << name << ' ' << help << '\n';
    out << "# TYPE " << name << " counter\n";
    out << name << ' ' << value << '\n';
}

}  // namespace

void record_http(unsigned status) {
    Counters& c = counters();
    if (status >= 200 && status < 300) {
        c.http_2xx.fetch_add(1, std::memory_order_relaxed);
    } else if (status >= 300 && status < 400) {
        c.http_3xx.fetch_add(1, std::memory_order_relaxed);
    } else if (status >= 400 && status < 500) {
        c.http_4xx.fetch_add(1, std::memory_order_relaxed);
    } else if (status >= 500) {
        c.http_5xx.fetch_add(1, std::memory_order_relaxed);
    } else {
        c.http_other.fetch_add(1, std::memory_order_relaxed);
    }
}

void record_authz_allow() { counters().authz_allow.fetch_add(1, std::memory_order_relaxed); }
void record_authz_login_required() {
    counters().authz_login_required.fetch_add(1, std::memory_order_relaxed);
}
void record_authz_forbidden() {
    counters().authz_forbidden.fetch_add(1, std::memory_order_relaxed);
}
void record_authz_rate_limited() {
    counters().authz_rate_limited.fetch_add(1, std::memory_order_relaxed);
}
void record_authz_bad_request() {
    counters().authz_bad_request.fetch_add(1, std::memory_order_relaxed);
}
void record_login_ok() { counters().login_ok.fetch_add(1, std::memory_order_relaxed); }
void record_login_failed() { counters().login_failed.fetch_add(1, std::memory_order_relaxed); }
void record_step_up_ok() { counters().step_up_ok.fetch_add(1, std::memory_order_relaxed); }
void record_step_up_failed() {
    counters().step_up_failed.fetch_add(1, std::memory_order_relaxed);
}
void record_oauth_start() { counters().oauth_start.fetch_add(1, std::memory_order_relaxed); }
void record_oauth_ok() { counters().oauth_ok.fetch_add(1, std::memory_order_relaxed); }
void record_oauth_failed() { counters().oauth_failed.fetch_add(1, std::memory_order_relaxed); }
void record_session_created() {
    counters().sessions_created.fetch_add(1, std::memory_order_relaxed);
}
void record_session_revoked() {
    counters().sessions_revoked.fetch_add(1, std::memory_order_relaxed);
}

std::string render(std::size_t active_sessions) {
    Counters& c = counters();
    const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::steady_clock::now() - process_start)
                            .count();

    std::ostringstream out;
    out << "# HELP smart_http_auth_up 1 when the admin console is serving metrics.\n";
    out << "# TYPE smart_http_auth_up gauge\n";
    out << "smart_http_auth_up 1\n";
    out << "# HELP smart_http_auth_uptime_seconds Process uptime.\n";
    out << "# TYPE smart_http_auth_uptime_seconds gauge\n";
    out << "smart_http_auth_uptime_seconds " << uptime << '\n';
    out << "# HELP smart_http_auth_sessions_active Active (non-revoked) sessions.\n";
    out << "# TYPE smart_http_auth_sessions_active gauge\n";
    out << "smart_http_auth_sessions_active " << active_sessions << '\n';

    write_counter(out, "smart_http_auth_http_requests_total",
                  "HTTP responses by status class.", c.http_2xx.load() + c.http_3xx.load() +
                                                         c.http_4xx.load() +
                                                         c.http_5xx.load() +
                                                         c.http_other.load());
    write_counter(out, "smart_http_auth_http_2xx_total", "2xx responses.", c.http_2xx.load());
    write_counter(out, "smart_http_auth_http_3xx_total", "3xx responses.", c.http_3xx.load());
    write_counter(out, "smart_http_auth_http_4xx_total", "4xx responses.", c.http_4xx.load());
    write_counter(out, "smart_http_auth_http_5xx_total", "5xx responses.", c.http_5xx.load());

    write_counter(out, "smart_http_auth_authorize_allow_total", "Authorized requests.",
                  c.authz_allow.load());
    write_counter(out, "smart_http_auth_authorize_login_required_total",
                  "Requests that need a login.", c.authz_login_required.load());
    write_counter(out, "smart_http_auth_authorize_forbidden_total",
                  "Requests denied by ACL or policy.", c.authz_forbidden.load());
    write_counter(out, "smart_http_auth_authorize_rate_limited_total",
                  "Requests shed by rate limits.", c.authz_rate_limited.load());
    write_counter(out, "smart_http_auth_authorize_bad_request_total",
                  "Requests with an invalid path or input.", c.authz_bad_request.load());

    write_counter(out, "smart_http_auth_login_total", "Successful password logins.",
                  c.login_ok.load());
    write_counter(out, "smart_http_auth_login_failed_total", "Failed password logins.",
                  c.login_failed.load());
    write_counter(out, "smart_http_auth_step_up_total", "Successful second-factor steps.",
                  c.step_up_ok.load());
    write_counter(out, "smart_http_auth_step_up_failed_total", "Failed second-factor steps.",
                  c.step_up_failed.load());
    write_counter(out, "smart_http_auth_oauth_start_total", "OAuth redirects started.",
                  c.oauth_start.load());
    write_counter(out, "smart_http_auth_oauth_ok_total", "OAuth callbacks that succeeded.",
                  c.oauth_ok.load());
    write_counter(out, "smart_http_auth_oauth_failed_total", "OAuth callbacks that failed.",
                  c.oauth_failed.load());
    write_counter(out, "smart_http_auth_sessions_created_total", "Sessions issued.",
                  c.sessions_created.load());
    write_counter(out, "smart_http_auth_sessions_revoked_total", "Sessions revoked.",
                  c.sessions_revoked.load());
    return out.str();
}

}  // namespace sha::metrics
