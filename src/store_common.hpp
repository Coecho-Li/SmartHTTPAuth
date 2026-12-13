// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <exception>
#include <string>
#include <string_view>
#include <vector>

#include "db.hpp"

namespace sha::store {

// Shared schema bookkeeping for every database this service owns. Each
// database has its own `meta` table so that the user stores and the system
// store can be migrated independently.
inline std::vector<std::string> meta_table_statements(db::Dialect dialect) {
    switch (dialect) {
        case db::Dialect::Sqlite:
        case db::Dialect::Postgres:
            return {"CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)"};
        case db::Dialect::Mysql:
            return {"CREATE TABLE IF NOT EXISTS meta (name VARCHAR(64) NOT NULL, "
                    "value TEXT NOT NULL, PRIMARY KEY (name)) "
                    "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"};
    }
    return {};
}

inline std::int64_t read_schema_version(db::Database& database) {
    auto statement = database.prepare("SELECT value FROM meta WHERE name = ?");
    statement->bind(1, "schema_version");
    if (!statement->step()) {
        return 0;
    }
    const std::string value = statement->column_text(0);
    if (value.empty()) {
        return 0;
    }
    try {
        return std::stoll(value);
    } catch (const std::exception&) {
        throw db::Error("meta.schema_version is not a number: " + value);
    }
}

inline void write_schema_version(db::Database& database, std::int64_t version) {
    {
        auto remove = database.prepare("DELETE FROM meta WHERE name = ?");
        remove->bind(1, "schema_version");
        remove->step();
    }
    auto insert = database.prepare("INSERT INTO meta (name, value) VALUES (?, ?)");
    insert->bind(1, "schema_version").bind(2, std::to_string(version));
    insert->step();
}

// Creates the meta table, refuses databases written by a newer binary and
// applies `create_version_1` when the stored version is still 0.
inline void migrate_schema(db::Database& database, std::int64_t current_version,
                           const std::vector<std::string>& create_version_1) {
    if (database.dialect() == db::Dialect::Postgres) {
        throw db::Error("postgres stores are not implemented yet");
    }

    for (const std::string& statement : meta_table_statements(database.dialect())) {
        database.exec(statement);
    }

    const std::int64_t version = read_schema_version(database);
    if (version > current_version) {
        throw db::Error("schema version " + std::to_string(version) +
                        " is newer than this binary supports (" +
                        std::to_string(current_version) + ")");
    }
    if (version >= current_version) {
        return;
    }

    // Every statement is idempotent, so a crash halfway through is repaired
    // by the next start, which still sees the old schema version.
    if (version < 1) {
        for (const std::string& statement : create_version_1) {
            database.exec(statement);
        }
    }
    write_schema_version(database, current_version);
}

}  // namespace sha::store
