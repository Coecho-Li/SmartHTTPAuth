// SPDX-License-Identifier: GPL-3.0-or-later
#include <mysql.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "db.hpp"

namespace sha::db {

namespace {

// `is_null` is `my_bool*` in older Connector/C releases and `bool*` in newer
// ones; derive the flag type instead of guessing.
using NullFlag = std::remove_pointer_t<decltype(MYSQL_BIND{}.is_null)>;

// Inline buffer for short text values; larger values are fetched by length.
constexpr unsigned long kTextBufferSize = 512;

void throw_mysql(MYSQL* handle, MYSQL_STMT* statement, std::string_view context) {
    std::string message(context);
    message += ": ";
    if (statement != nullptr) {
        message += mysql_stmt_error(statement);
    } else if (handle != nullptr) {
        message += mysql_error(handle);
    } else {
        message += "unknown mysql error";
    }
    throw Error(message);
}

// Splits mysql://user:password@host:port/database. Passwords may contain
// `:` and `@`, so the userinfo is delimited by the first `:` and the last
// `@` of the authority part.
struct Dsn {
    std::string user;
    std::string password;
    std::string host;
    unsigned int port = 3306;
    std::string database;
    bool tls = false;
    bool verify_certificate = false;
};

Dsn parse_mysql_dsn(std::string_view dsn) {
    constexpr std::string_view kScheme = "mysql://";
    Dsn parsed;
    if (dsn.substr(0, kScheme.size()) != kScheme) {
        throw Error("mysql DSN must start with mysql://");
    }
    const std::string_view rest = dsn.substr(kScheme.size());
    const std::size_t at = rest.rfind('@');
    if (at == std::string_view::npos) {
        throw Error("mysql DSN is missing '@host'");
    }
    const std::string_view userinfo = rest.substr(0, at);
    const std::string_view address = rest.substr(at + 1);

    const std::size_t colon = userinfo.find(':');
    if (colon == std::string_view::npos) {
        throw Error("mysql DSN is missing the password");
    }
    parsed.user = std::string(userinfo.substr(0, colon));
    parsed.password = std::string(userinfo.substr(colon + 1));
    if (parsed.user.empty()) {
        throw Error("mysql DSN has an empty user");
    }

    const std::size_t slash = address.find('/');
    if (slash == std::string::npos) {
        throw Error("mysql DSN is missing '/database'");
    }
    std::string_view database = address.substr(slash + 1);
    const std::size_t question = database.find('?');
    if (question != std::string_view::npos) {
        // The Connector/C API takes no DSN query string; historically the
        // whole thing silently became part of the database name. Accept only
        // the TLS switch the examples show and reject the rest.
        const std::string_view query = database.substr(question + 1);
        database = database.substr(0, question);
        std::size_t start = 0;
        while (start <= query.size()) {
            const std::size_t amp = query.find('&', start);
            const std::string_view pair =
                query.substr(start, amp == std::string_view::npos ? std::string_view::npos
                                                                  : amp - start);
            const std::size_t equals = pair.find('=');
            const std::string_view name = pair.substr(0, equals);
            const std::string_view value =
                equals == std::string_view::npos ? std::string_view{} : pair.substr(equals + 1);
            if (name == "sslmode") {
                if (value == "disable") {
                    parsed.tls = false;
                } else if (value == "prefer" || value == "require" || value == "required") {
                    parsed.tls = true;
                } else if (value == "verify-ca" || value == "verify-full") {
                    parsed.tls = true;
                    parsed.verify_certificate = true;
                } else {
                    throw Error("mysql DSN sslmode must be one of: disable, prefer, require, "
                                "verify-ca, verify-full");
                }
            } else if (!name.empty()) {
                throw Error("mysql DSN parameter \"" + std::string(name) + "\" is not supported");
            }
            if (amp == std::string_view::npos) {
                break;
            }
            start = amp + 1;
        }
    }
    parsed.database = std::string(database);
    const std::string_view host_port = address.substr(0, slash);
    const std::size_t host_colon = host_port.rfind(':');
    if (host_colon == std::string_view::npos) {
        parsed.host = std::string(host_port);
    } else {
        parsed.host = std::string(host_port.substr(0, host_colon));
        const std::string port(host_port.substr(host_colon + 1));
        try {
            parsed.port = static_cast<unsigned int>(std::stoul(port));
        } catch (const std::exception&) {
            throw Error("mysql DSN has an invalid port: " + port);
        }
    }
    if (parsed.host.empty()) {
        parsed.host = "127.0.0.1";
    }
    if (parsed.database.empty()) {
        throw Error("mysql DSN has an empty database name");
    }
    return parsed;
}

bool is_integer_type(enum_field_types type) {
    switch (type) {
        case MYSQL_TYPE_TINY:
        case MYSQL_TYPE_SHORT:
        case MYSQL_TYPE_LONG:
        case MYSQL_TYPE_INT24:
        case MYSQL_TYPE_LONGLONG:
        case MYSQL_TYPE_YEAR:
            return true;
        default:
            return false;
    }
}

class MysqlStatement final : public Statement {
   public:
    MysqlStatement(MYSQL* handle, MYSQL_STMT* statement)
        : handle_(handle), statement_(statement), param_count_(mysql_stmt_param_count(statement)) {
        params_.resize(param_count_);
        bound_.assign(param_count_, false);

        MYSQL_RES* metadata = mysql_stmt_result_metadata(statement_);
        if (metadata != nullptr) {
            const unsigned int fields = mysql_num_fields(metadata);
            field_is_integer_.resize(fields);
            for (unsigned int i = 0; i < fields; ++i) {
                const MYSQL_FIELD* field = mysql_fetch_field_direct(metadata, i);
                field_is_integer_[i] = is_integer_type(field->type);
            }
            mysql_free_result(metadata);
        }
    }

    ~MysqlStatement() override {
        if (statement_ != nullptr) {
            mysql_stmt_close(statement_);
        }
    }

    Statement& bind(int index, std::int64_t value) override {
        Param& param = at(index);
        param.kind = Param::Kind::Integer;
        param.integer = value;
        bound_[static_cast<std::size_t>(index - 1)] = true;
        return *this;
    }

    Statement& bind(int index, std::string_view value) override {
        Param& param = at(index);
        param.kind = Param::Kind::Text;
        param.text.assign(value);
        bound_[static_cast<std::size_t>(index - 1)] = true;
        return *this;
    }

    Statement& bind_null(int index) override {
        Param& param = at(index);
        param.kind = Param::Kind::Null;
        bound_[static_cast<std::size_t>(index - 1)] = true;
        return *this;
    }

    bool step() override {
        if (!executed_) {
            execute();
        }
        // Statements without a result set (INSERT/UPDATE/DELETE/DDL) report
        // CR_COMMANDS_OUT_OF_SYNC when fetched on MariaDB, so do not try.
        if (field_is_integer_.empty()) {
            return false;
        }

        const int result = mysql_stmt_fetch(statement_);
        if (result == MYSQL_NO_DATA) {
            return false;
        }
        if (result != 0 && result != MYSQL_DATA_TRUNCATED) {
            throw_mysql(handle_, statement_, "fetch");
        }

        for (unsigned int i = 0; i < result_nulls_.size(); ++i) {
            if (result_nulls_[i]) {
                columns_[i].clear();
                continue;
            }
            if (field_is_integer_[i]) {
                columns_[i] = std::to_string(result_integers_[i]);
                continue;
            }
            const unsigned long length = result_lengths_[i];
            if (length <= text_buffers_[i].size()) {
                columns_[i].assign(text_buffers_[i].data(), length);
            } else {
                columns_[i] = fetch_text_column(i, length);
            }
        }
        return true;
    }

    std::int64_t column_int(int index) const override {
        const std::string& value = column(index);
        if (value.empty()) {
            return 0;
        }
        try {
            return std::stoll(value);
        } catch (const std::exception&) {
            return 0;
        }
    }

    std::string column_text(int index) const override { return column(index); }

    bool column_null(int index) const override {
        check_column(index);
        return result_nulls_[static_cast<std::size_t>(index)] != 0;
    }

    void reset() override {
        mysql_stmt_reset(statement_);
        std::fill(bound_.begin(), bound_.end(), false);
        executed_ = false;
    }

   private:
    struct Param {
        enum class Kind { Null, Integer, Text };
        Kind kind = Kind::Null;
        std::int64_t integer = 0;
        std::string text;
    };

    Param& at(int index) {
        if (index < 1 || static_cast<std::size_t>(index) > params_.size()) {
            throw Error("mysql bind index out of range: " + std::to_string(index));
        }
        return params_[static_cast<std::size_t>(index - 1)];
    }

    const std::string& column(int index) const {
        check_column(index);
        return columns_[static_cast<std::size_t>(index)];
    }

    void check_column(int index) const {
        if (index < 0 || static_cast<std::size_t>(index) >= columns_.size()) {
            throw Error("mysql column index out of range: " + std::to_string(index));
        }
    }

    void execute() {
        if (param_count_ > 0) {
            param_binds_.assign(param_count_, MYSQL_BIND{});
            param_nulls_.assign(param_count_, 0);
            param_lengths_.assign(param_count_, 0);

            for (std::size_t i = 0; i < param_count_; ++i) {
                MYSQL_BIND& bind = param_binds_[i];
                bind.is_null = &param_nulls_[i];
                bind.length = &param_lengths_[i];
                const Param& param = params_[i];
                if (!bound_[i] || param.kind == Param::Kind::Null) {
                    param_nulls_[i] = 1;
                    bind.buffer_type = MYSQL_TYPE_NULL;
                    continue;
                }
                if (param.kind == Param::Kind::Integer) {
                    bind.buffer_type = MYSQL_TYPE_LONGLONG;
                    bind.buffer = const_cast<std::int64_t*>(&param.integer);
                    bind.buffer_length = sizeof(param.integer);
                    continue;
                }
                bind.buffer_type = MYSQL_TYPE_STRING;
                bind.buffer = const_cast<char*>(param.text.data());
                bind.buffer_length = static_cast<unsigned long>(param.text.size());
                param_lengths_[i] = static_cast<unsigned long>(param.text.size());
            }

            if (mysql_stmt_bind_param(statement_, param_binds_.data()) != 0) {
                throw_mysql(handle_, statement_, "bind parameter");
            }
        }

        if (mysql_stmt_execute(statement_) != 0) {
            throw_mysql(handle_, statement_, "execute");
        }

        if (!field_is_integer_.empty() && !result_bound_) {
            bind_result();
        }
        executed_ = true;
    }

    void bind_result() {
        const std::size_t fields = field_is_integer_.size();
        result_binds_.assign(fields, MYSQL_BIND{});
        result_nulls_.assign(fields, 0);
        result_lengths_.assign(fields, 0);
        result_integers_.assign(fields, 0);
        columns_.assign(fields, std::string{});
        text_buffers_.resize(fields);

        for (std::size_t i = 0; i < fields; ++i) {
            MYSQL_BIND& bind = result_binds_[i];
            bind.is_null = &result_nulls_[i];
            bind.length = &result_lengths_[i];
            if (field_is_integer_[i]) {
                bind.buffer_type = MYSQL_TYPE_LONGLONG;
                bind.buffer = &result_integers_[i];
                bind.buffer_length = sizeof(result_integers_[i]);
            } else {
                // Short values fit the inline buffer; long ones are fetched
                // separately once their real length is known.
                text_buffers_[i].assign(kTextBufferSize, '\0');
                bind.buffer_type = MYSQL_TYPE_STRING;
                bind.buffer = text_buffers_[i].data();
                bind.buffer_length = kTextBufferSize;
            }
        }

        if (mysql_stmt_bind_result(statement_, result_binds_.data()) != 0) {
            throw_mysql(handle_, statement_, "bind result");
        }
        if (mysql_stmt_store_result(statement_) != 0) {
            throw_mysql(handle_, statement_, "store result");
        }
        result_bound_ = true;
    }

    std::string fetch_text_column(unsigned int index, unsigned long length) {
        std::string value(length, '\0');
        MYSQL_BIND bind{};
        unsigned long actual = 0;
        NullFlag is_null = 0;
        bind.buffer_type = MYSQL_TYPE_STRING;
        bind.buffer = value.data();
        bind.buffer_length = length;
        bind.length = &actual;
        bind.is_null = &is_null;
        if (mysql_stmt_fetch_column(statement_, &bind, index, 0) != 0) {
            throw_mysql(handle_, statement_, "fetch column");
        }
        if (is_null) {
            return {};
        }
        value.resize(actual);
        return value;
    }

    MYSQL* handle_ = nullptr;
    MYSQL_STMT* statement_ = nullptr;
    std::size_t param_count_ = 0;

    std::vector<Param> params_;
    std::vector<bool> bound_;

    std::vector<MYSQL_BIND> param_binds_;
    std::vector<NullFlag> param_nulls_;
    std::vector<unsigned long> param_lengths_;

    std::vector<bool> field_is_integer_;
    std::vector<MYSQL_BIND> result_binds_;
    std::vector<NullFlag> result_nulls_;
    std::vector<unsigned long> result_lengths_;
    std::vector<std::int64_t> result_integers_;
    std::vector<std::string> columns_;
    std::vector<std::string> text_buffers_;

    bool executed_ = false;
    bool result_bound_ = false;
};

class MysqlDatabase final : public Database {
   public:
    explicit MysqlDatabase(const std::string& dsn) {
        const Dsn parsed = parse_mysql_dsn(dsn);
        handle_ = mysql_init(nullptr);
        if (handle_ == nullptr) {
            throw Error("mysql_init failed");
        }

        const char* charset = "utf8mb4";
        mysql_options(handle_, MYSQL_SET_CHARSET_NAME, charset);
        unsigned int timeout = 10;
        mysql_options(handle_, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);

        unsigned long flags = CLIENT_FOUND_ROWS;
        if (parsed.tls) {
            // Request TLS and refuse a server that cannot negotiate it. The
            // Connector/C API also reads CA paths from the default option
            // files; `verify-ca`/`verify-full` additionally require a valid
            // server certificate chain.
            mysql_ssl_set(handle_, nullptr, nullptr, nullptr, nullptr, nullptr);
            flags |= CLIENT_SSL;
            if (parsed.verify_certificate) {
                bool verify = true;
                mysql_options(handle_, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &verify);
            }
        }

        if (mysql_real_connect(handle_, parsed.host.c_str(), parsed.user.c_str(),
                               parsed.password.c_str(), parsed.database.c_str(), parsed.port,
                               nullptr, flags) == nullptr) {
            const std::string message = mysql_error(handle_);
            mysql_close(handle_);
            handle_ = nullptr;
            throw Error("mysql connect to " + parsed.host + ":" +
                        std::to_string(parsed.port) + "/" + parsed.database + ": " + message);
        }

        exec("SET NAMES utf8mb4");
        exec("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION'");
    }

    ~MysqlDatabase() override {
        if (handle_ != nullptr) {
            mysql_close(handle_);
        }
    }

    Dialect dialect() const override { return Dialect::Mysql; }

    std::unique_ptr<Statement> prepare(std::string_view sql) override {
        MYSQL_STMT* statement = mysql_stmt_init(handle_);
        if (statement == nullptr) {
            throw_mysql(handle_, nullptr, "stmt init");
        }
        const std::string text(sql);
        if (mysql_stmt_prepare(statement, text.data(), static_cast<unsigned long>(text.size())) !=
            0) {
            const std::string message = mysql_stmt_error(statement);
            mysql_stmt_close(statement);
            throw Error("mysql prepare: " + message + " [" + text + "]");
        }
        return std::make_unique<MysqlStatement>(handle_, statement);
    }

    void exec(std::string_view sql) override {
        if (mysql_real_query(handle_, sql.data(), static_cast<unsigned long>(sql.size())) != 0) {
            throw_mysql(handle_, nullptr, "query");
        }
        // Multi-statement mode is off, so a result can only come from a
        // single - harmless to drain if it happens.
        MYSQL_RES* result = mysql_store_result(handle_);
        if (result != nullptr) {
            mysql_free_result(result);
        }
    }

    std::int64_t last_insert_rowid() override {
        return static_cast<std::int64_t>(mysql_insert_id(handle_));
    }

    std::int64_t changes() override {
        return static_cast<std::int64_t>(mysql_affected_rows(handle_));
    }

    void begin() override { exec("START TRANSACTION"); }
    void commit() override { exec("COMMIT"); }

    void rollback() override {
        MYSQL_RES* result = nullptr;
        if (mysql_real_query(handle_, "ROLLBACK", 8) != 0) {
            throw_mysql(handle_, nullptr, "rollback");
        }
        result = mysql_store_result(handle_);
        if (result != nullptr) {
            mysql_free_result(result);
        }
    }

   private:
    MYSQL* handle_ = nullptr;
};

}  // namespace

std::unique_ptr<Database> open_mysql(const std::string& dsn) {
    return std::make_unique<MysqlDatabase>(dsn);
}

}  // namespace sha::db
