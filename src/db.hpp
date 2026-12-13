// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sha::db {

class Error : public std::runtime_error {
   public:
    using std::runtime_error::runtime_error;
};

// SQL dialect of a backend. Schema DDL and a few type names differ between
// them, everything else stays portable.
enum class Dialect { Sqlite, Mysql, Postgres };

// Minimal SQL interface shared by every backend. Statements use `?`
// placeholders; backends with numbered placeholders translate internally.
//
// A statement must be finished (fully stepped to the end, or destroyed)
// before the next one runs on the same connection: MySQL rejects commands
// while a result set is still open.
class Statement {
   public:
    virtual ~Statement() = default;

    // Bind indices are 1-based, column indices are 0-based.
    virtual Statement& bind(int index, std::int64_t value) = 0;
    virtual Statement& bind(int index, std::string_view value) = 0;
    virtual Statement& bind_null(int index) = 0;

    // Advances the cursor. Returns true when a row is available.
    virtual bool step() = 0;

    virtual std::int64_t column_int(int index) const = 0;
    virtual std::string column_text(int index) const = 0;
    virtual bool column_null(int index) const = 0;

    virtual void reset() = 0;
};

class Database {
   public:
    virtual ~Database() = default;

    virtual Dialect dialect() const = 0;

    virtual std::unique_ptr<Statement> prepare(std::string_view sql) = 0;

    // Runs one or more statements without parameters (DDL, PRAGMA, ...).
    virtual void exec(std::string_view sql) = 0;

    virtual std::int64_t last_insert_rowid() = 0;

    // Rows changed by the most recent INSERT/UPDATE/DELETE.
    virtual std::int64_t changes() = 0;

    virtual void begin() = 0;
    virtual void commit() = 0;
    virtual void rollback() = 0;
};

// Opens (and creates) a SQLite database. Throws db::Error on failure.
std::unique_ptr<Database> open_sqlite(const std::string& path);

// Opens a MySQL/MariaDB database using a DSN of the form
//   mysql://user:password@host:port/database
// Throws db::Error on failure.
std::unique_ptr<Database> open_mysql(const std::string& dsn);

// Opens a PostgreSQL database using a DSN of the form
//   postgres://user:password@host:port/database?schema=name&sslmode=prefer
// `schema`, when present, is validated as a plain identifier and becomes the
// session search_path; `create_schema=1` creates it first.
// Throws db::Error on failure.
std::unique_ptr<Database> open_postgres(const std::string& dsn);

// RAII transaction: rolls back unless commit() succeeds.
class Transaction {
   public:
    explicit Transaction(Database& database) : database_(database) { database_.begin(); }
    ~Transaction() {
        if (!finished_) {
            try {
                database_.rollback();
            } catch (...) {
            }
        }
    }

    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;

    void commit() {
        database_.commit();
        finished_ = true;
    }

   private:
    Database& database_;
    bool finished_ = false;
};

}  // namespace sha::db
