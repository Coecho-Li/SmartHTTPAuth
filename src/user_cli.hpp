// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace sha {

struct Options;

// `user add|passwd|list|disable|enable`: manage users in an SQL namespace.
int run_user_command(const Options& options);

// `init-db --namespace <name>`: create or migrate the namespace schema.
int run_init_db(const Options& options);

}  // namespace sha
