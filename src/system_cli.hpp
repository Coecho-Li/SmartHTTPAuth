// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace sha {

struct Options;

// `session list|revoke`: inspect and revoke rows in the system store.
int run_session_command(const Options& options);

// `key rotate-ticket`: replace the nginx ticket signing key.
int run_key_command(const Options& options);

}  // namespace sha
