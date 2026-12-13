// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#include "db.hpp"
#include "users.hpp"

namespace sha::store {

// Current user-database schema version. Bumped together with migrations.
inline constexpr std::int64_t kUserSchemaVersion = 1;

// Creates or upgrades the user tables. Throws db::Error on failure or when
// the database was written by a newer binary.
void migrate_user_schema(db::Database& database);

class SqlUserStore final : public users::UserSource {
   public:
    SqlUserStore(std::unique_ptr<db::Database> database, std::string namespace_name);

    std::optional<users::User> find(std::string_view username_lower) const override;
    std::vector<users::User> list() const override;

    std::size_t count() const;

    // Admin console and CLI need direct access for mutations.
    db::Database& database() { return *database_; }
    const std::string& namespace_name() const { return namespace_name_; }

   private:
    users::User read_user(db::Statement& statement) const;
    std::vector<std::string> read_groups(std::string_view user_id) const;

    mutable std::mutex mutex_;
    std::unique_ptr<db::Database> database_;
    std::string namespace_name_;
};

std::unique_ptr<SqlUserStore> open_sqlite_user_store(const std::string& path,
                                                     const std::string& namespace_name);

// Opens the store configured for a namespace. CSV/TXT/inline namespaces are
// handled by sha::users::make_source and are rejected here.
std::unique_ptr<SqlUserStore> open_user_store(const config::Namespace& ns);

}  // namespace sha::store
