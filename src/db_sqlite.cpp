// SPDX-License-Identifier: GPL-3.0-or-later
#include "db.hpp"

#include <sqlite3.h>

#include <utility>

namespace sha::db {

namespace {

void throw_sqlite(int code, sqlite3* handle, std::string_view context) {
    std::string message(context);
    message += ": ";
    message += handle != nullptr ? sqlite3_errmsg(handle) : sqlite3_errstr(code);
    throw Error(message);
}

class SqliteStatement final : public Statement {
   public:
    SqliteStatement(sqlite3* handle, sqlite3_stmt* statement)
        : handle_(handle), statement_(statement) {}

    ~SqliteStatement() override {
        if (statement_ != nullptr) {
            sqlite3_finalize(statement_);
        }
    }

    Statement& bind(int index, std::int64_t value) override {
        check(sqlite3_bind_int64(statement_, index, value), "bind integer");
        return *this;
    }

    Statement& bind(int index, std::string_view value) override {
        check(sqlite3_bind_text(statement_, index, value.data(),
                                static_cast<int>(value.size()), SQLITE_TRANSIENT),
              "bind text");
        return *this;
    }

    Statement& bind_null(int index) override {
        check(sqlite3_bind_null(statement_, index), "bind null");
        return *this;
    }

    bool step() override {
        const int result = sqlite3_step(statement_);
        if (result == SQLITE_ROW) {
            return true;
        }
        if (result == SQLITE_DONE) {
            return false;
        }
        throw_sqlite(result, handle_, "step");
        return false;
    }

    std::int64_t column_int(int index) const override {
        return sqlite3_column_int64(statement_, index);
    }

    std::string column_text(int index) const override {
        const auto* text = sqlite3_column_text(statement_, index);
        if (text == nullptr) {
            return {};
        }
        const int bytes = sqlite3_column_bytes(statement_, index);
        return std::string(reinterpret_cast<const char*>(text), static_cast<std::size_t>(bytes));
    }

    bool column_null(int index) const override {
        return sqlite3_column_type(statement_, index) == SQLITE_NULL;
    }

    void reset() override {
        check(sqlite3_reset(statement_), "reset");
        sqlite3_clear_bindings(statement_);
    }

   private:
    void check(int code, std::string_view context) const {
        if (code != SQLITE_OK) {
            throw_sqlite(code, handle_, context);
        }
    }

    sqlite3* handle_ = nullptr;
    sqlite3_stmt* statement_ = nullptr;
};

class SqliteDatabase final : public Database {
   public:
    explicit SqliteDatabase(const std::string& path) {
        const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        if (sqlite3_open_v2(path.c_str(), &handle_, flags, nullptr) != SQLITE_OK) {
            const std::string message =
                handle_ != nullptr ? sqlite3_errmsg(handle_) : "cannot open database";
            if (handle_ != nullptr) {
                sqlite3_close(handle_);
            }
            throw Error("sqlite open " + path + ": " + message);
        }
        sqlite3_busy_timeout(handle_, 5000);
        exec("PRAGMA foreign_keys = ON");
        exec("PRAGMA journal_mode = WAL");
        exec("PRAGMA synchronous = NORMAL");
    }

    ~SqliteDatabase() override {
        if (handle_ != nullptr) {
            sqlite3_close(handle_);
        }
    }

    Dialect dialect() const override { return Dialect::Sqlite; }

    std::unique_ptr<Statement> prepare(std::string_view sql) override {
        sqlite3_stmt* statement = nullptr;
        const int result = sqlite3_prepare_v2(handle_, sql.data(), static_cast<int>(sql.size()),
                                              &statement, nullptr);
        if (result != SQLITE_OK) {
            throw_sqlite(result, handle_, "prepare");
        }
        return std::make_unique<SqliteStatement>(handle_, statement);
    }

    void exec(std::string_view sql) override {
        char* error = nullptr;
        const int result = sqlite3_exec(handle_, std::string(sql).c_str(), nullptr, nullptr, &error);
        if (result != SQLITE_OK) {
            const std::string message = error != nullptr ? error : sqlite3_errmsg(handle_);
            sqlite3_free(error);
            throw Error("sqlite exec: " + message);
        }
    }

    std::int64_t last_insert_rowid() override { return sqlite3_last_insert_rowid(handle_); }

    std::int64_t changes() override { return sqlite3_changes(handle_); }

    void begin() override { exec("BEGIN IMMEDIATE"); }
    void commit() override { exec("COMMIT"); }

    void rollback() override {
        if (sqlite3_get_autocommit(handle_) == 0) {
            exec("ROLLBACK");
        }
    }

   private:
    sqlite3* handle_ = nullptr;
};

}  // namespace

std::unique_ptr<Database> open_sqlite(const std::string& path) {
    return std::make_unique<SqliteDatabase>(path);
}

}  // namespace sha::db
