// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <string>

// Process-local counters exposed as Prometheus text on the loopback admin
// console. Counters live for the lifetime of the process, so they survive a
// hot configuration reload; they are not shared between instances.
namespace sha::metrics {

void record_http(unsigned status);
void record_authz_allow();
void record_authz_login_required();
void record_authz_forbidden();
void record_authz_rate_limited();
void record_authz_bad_request();
void record_login_ok();
void record_login_failed();
void record_step_up_ok();
void record_step_up_failed();
void record_oauth_start();
void record_oauth_ok();
void record_oauth_failed();
void record_session_created();
void record_session_revoked();

// Prometheus exposition text. `active_sessions` is read from the system store
// at scrape time instead of being tracked twice.
std::string render(std::size_t active_sessions);

}  // namespace sha::metrics
