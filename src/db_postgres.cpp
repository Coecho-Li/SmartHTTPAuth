// SPDX-License-Identifier: GPL-3.0-or-later
#include <libpq-fe.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "db.hpp"

namespace sha::db {

namespace {

// PostgreSQL identifiers used in `SET search_path` cannot be bound as
// parameters. Restrict the configured schema name to a conservative subset
// and quote it, so a hostile DSN cannot inject SQL.
bool is_safe_identifier(std::string_view text) {
    if (text.empty() || text.size() > 63) {
        return false;
    }
    const auto valid_first = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    };
    const auto valid = [&](char c) {
        return valid_first(c) || (c >= '0' && c <= '9');
    };
    if (!valid_first(text.front())) {
        return false;
    }
    for (const char c : text) {
        if (!valid(c)) {
            return false;
        }
    }
    return true;
}

std::string percent_decode(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%') {
            out.push_back(text[i]);
            continue;
        }
        if (i + 2 >= text.size()) {
            throw Error("postgres DSN has a truncated percent escape");
        }
        const auto digit = [](char c) -> int {
            if (c >= '0' && c <= '9') {
                return c - '0';
            }
            if (c >= 'a' && c <= 'f') {
                return c - 'a' + 10;
            }
            if (c >= 'A' && c <= 'F') {
                return c - 'A' + 10;
            }
            return -1;
        };
        const int high = digit(text[i + 1]);
        const int low = digit(text[i + 2]);
        if (high < 0 || low < 0) {
            throw Error("postgres DSN has a bad percent escape");
        }
        out.push_back(static_cast<char>((high << 4) | low));
        i += 2;
    }
    return out;
}

// postgres://user:password@host:port/database?schema=name&sslmode=prefer
// The user and password may be percent-encoded; the database name must be a
// plain identifier-style token to keep error messages unambiguous.
struct Dsn {
    std::string user;
    std::string password;
    std::string host;
    unsigned int port = 5432;
    std::string database;
    std::string schema;
    std::string sslmode;
    bool create_schema = false;
};

Dsn parse_postgres_dsn(std::string_view dsn) {
    Dsn parsed;
    if (dsn.rfind("postgres://", 0) == 0) {
        dsn.remove_prefix(std::strlen("postgres://"));
    } else if (dsn.rfind("postgresql://", 0) == 0) {
        dsn.remove_prefix(std::strlen("postgresql://"));
    } else {
        throw Error("postgres DSN must start with postgres:// or postgresql://");
    }

    const std::size_t at = dsn.rfind('@');
    if (at == std::string_view::npos) {
        throw Error("postgres DSN is missing '@host'");
    }
    const std::string_view userinfo = dsn.substr(0, at);
    const std::string_view address = dsn.substr(at + 1);

    const std::size_t colon = userinfo.find(':');
    if (colon == std::string_view::npos) {
        throw Error("postgres DSN is missing the password");
    }
    parsed.user = percent_decode(userinfo.substr(0, colon));
    parsed.password = percent_decode(userinfo.substr(colon + 1));
    if (parsed.user.empty()) {
        throw Error("postgres DSN has an empty user");
    }

    const std::size_t query_at = address.find('?');
    const std::string_view authority =
        address.substr(0, query_at == std::string_view::npos ? address.size() : query_at);
    const std::string_view query =
        query_at == std::string_view::npos ? std::string_view{} : address.substr(query_at + 1);

    const std::size_t slash = authority.find('/');
    if (slash == std::string_view::npos) {
        throw Error("postgres DSN is missing '/database'");
    }
    parsed.database = percent_decode(authority.substr(slash + 1));
    if (parsed.database.empty()) {
        throw Error("postgres DSN has an empty database name");
    }
    const std::string_view host_port = authority.substr(0, slash);
    const std::size_t host_colon = host_port.rfind(':');
    if (host_colon == std::string_view::npos) {
        parsed.host = std::string(host_port);
    } else {
        parsed.host = std::string(host_port.substr(0, host_colon));
        const std::string port(host_port.substr(host_colon + 1));
        try {
            parsed.port = static_cast<unsigned int>(std::stoul(port));
        } catch (const std::exception&) {
            throw Error("postgres DSN has an invalid port: " + port);
        }
        if (parsed.port == 0 || parsed.port > 65535) {
            throw Error("postgres DSN has an invalid port: " + port);
        }
    }
    if (parsed.host.empty()) {
        parsed.host = "127.0.0.1";
    }

    std::size_t cursor = 0;
    while (cursor <= query.size()) {
        const std::size_t amp = query.find('&', cursor);
        const std::string_view pair =
            query.substr(cursor, amp == std::string_view::npos ? std::string_view::npos
                                                               : amp - cursor);
        const std::size_t equals = pair.find('=');
        const std::string key(pair.substr(0, equals));
        const std::string value =
            equals == std::string_view::npos
                ? std::string{}
                : percent_decode(pair.substr(equals + 1));
        if (key == "schema") {
            parsed.schema = value;
        } else if (key == "sslmode") {
            parsed.sslmode = value;
        } else if (key == "create_schema") {
            parsed.create_schema = value == "1" || value == "true";
        } else if (!key.empty()) {
            throw Error("postgres DSN has an unknown option: " + key);
        }
        if (amp == std::string_view::npos) {
            break;
        }
        cursor = amp + 1;
    }

    if (!parsed.schema.empty()) {
        if (!is_safe_identifier(parsed.schema)) {
            throw Error("postgres DSN schema must match [A-Za-z_][A-Za-z0-9_]{0,62}");
        }
    }
    if (!parsed.sslmode.empty()) {
        const auto allowed = {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"};
        bool known = false;
        for (const char* candidate : allowed) {
            if (parsed.sslmode == candidate) {
                known = true;
                break;
            }
        }
        if (!known) {
            throw Error("postgres DSN has an invalid sslmode: " + parsed.sslmode);
        }
    }
    return parsed;
}

void throw_postgres(PGconn* handle, const PGresult* result, std::string_view context) {
    std::string message(context);
    message += ": ";
    if (result != nullptr) {
        message += PQresultErrorMessage(result);
    } else if (handle != nullptr) {
        message += PQerrorMessage(handle);
    } else {
        message += "unknown postgres error";
    }
    while (!message.empty() && (message.back() == '\n' || message.back() == '\r')) {
        message.pop_back();
    }
    throw Error(message);
}

// Rewrites `?` placeholders to `$1`, `$2`, ... while leaving question marks
// inside string literals, quoted identifiers and comments alone. The SQL text
// itself is always a compile-time constant; values are bound separately.
std::string translate_placeholders(std::string_view sql, int* count) {
    std::string out;
    out.reserve(sql.size() + 8);
    int placeholders = 0;
    char quote = '\0';
    for (std::size_t i = 0; i < sql.size(); ++i) {
        const char c = sql[i];
        if (quote != '\0') {
            out.push_back(c);
            if (c == quote) {
                // Doubling a quote escapes it inside both '' and "".
                if (i + 1 < sql.size() && sql[i + 1] == quote) {
                    out.push_back(sql[++i]);
                } else {
                    quote = '\0';
                }
            }
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            out.push_back(c);
            continue;
        }
        if (c == '-' && i + 1 < sql.size() && sql[i + 1] == '-') {
            out.push_back(c);
            out.push_back(sql[++i]);
            while (i + 1 < sql.size() && sql[i + 1] != '\n') {
                out.push_back(sql[++i]);
            }
            continue;
        }
        if (c == '/' && i + 1 < sql.size() && sql[i + 1] == '*') {
            out.push_back(c);
            out.push_back(sql[++i]);
            while (i + 1 < sql.size() && !(sql[i] == '*' && sql[i + 1] == '/')) {
                out.push_back(sql[++i]);
            }
            if (i + 1 < sql.size()) {
                out.push_back(sql[++i]);
            }
            continue;
        }
        if (c == '?') {
            ++placeholders;
            out.push_back('$');
            out += std::to_string(placeholders);
            continue;
        }
        out.push_back(c);
    }
    if (count != nullptr) {
        *count = placeholders;
    }
    return out;
}

class PostgresStatement final : public Statement {
   public:
    PostgresStatement(PGconn* handle, std::string sql, int param_count,
                      std::int64_t* last_changes)
        : handle_(handle),
          sql_(translate_placeholders(sql, nullptr)),
          param_count_(param_count),
          last_changes_(last_changes) {
        params_.resize(static_cast<std::size_t>(param_count_));
        bound_.assign(static_cast<std::size_t>(param_count_), false);
    }

    ~PostgresStatement() override {
        if (result_ != nullptr) {
            PQclear(result_);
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
        ++row_;
        return result_ != nullptr && row_ < PQntuples(result_);
    }

    std::int64_t column_int(int index) const override {
        const std::string value = column(index);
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
        return PQgetisnull(result_, row_, index) != 0;
    }

    void reset() override {
        if (result_ != nullptr) {
            PQclear(result_);
            result_ = nullptr;
        }
        row_ = -1;
        executed_ = false;
        std::fill(bound_.begin(), bound_.end(), false);
    }

   private:
    struct Param {
        enum class Kind { Null, Integer, Text };
        Kind kind = Kind::Null;
        std::int64_t integer = 0;
        std::string text;
    };

    Param& at(int index) {
        if (index < 1 || index > param_count_) {
            throw Error("postgres bind index out of range: " + std::to_string(index));
        }
        return params_[static_cast<std::size_t>(index - 1)];
    }

    std::string column(int index) const {
        check_column(index);
        if (PQgetisnull(result_, row_, index) != 0) {
            return {};
        }
        return std::string(PQgetvalue(result_, row_, index),
                           static_cast<std::size_t>(PQgetlength(result_, row_, index)));
    }

    void check_column(int index) const {
        if (result_ == nullptr || row_ < 0 || index < 0 || index >= PQnfields(result_)) {
            throw Error("postgres column index out of range: " + std::to_string(index));
        }
    }

    void execute() {
        // Values are sent out-of-band through PQexecParams: the SQL text never
        // contains user data.
        std::vector<std::string> values(static_cast<std::size_t>(param_count_));
        std::vector<const char*> pointers(static_cast<std::size_t>(param_count_), nullptr);
        for (int i = 0; i < param_count_; ++i) {
            const Param& param = params_[static_cast<std::size_t>(i)];
            if (!bound_[static_cast<std::size_t>(i)] || param.kind == Param::Kind::Null) {
                pointers[static_cast<std::size_t>(i)] = nullptr;
                continue;
            }
            if (param.kind == Param::Kind::Integer) {
                values[static_cast<std::size_t>(i)] = std::to_string(param.integer);
            } else {
                values[static_cast<std::size_t>(i)] = param.text;
            }
            pointers[static_cast<std::size_t>(i)] = values[static_cast<std::size_t>(i)].c_str();
        }

        result_ = PQexecParams(handle_, sql_.c_str(), param_count_,
                               /*paramTypes=*/nullptr, pointers.data(),
                               /*paramLengths=*/nullptr, /*paramFormats=*/nullptr,
                               /*resultFormat=*/0);
        if (result_ == nullptr) {
            throw_postgres(handle_, nullptr, "postgres execute");
        }
        const ExecStatusType status = PQresultStatus(result_);
        if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK) {
            throw_postgres(handle_, result_, "postgres execute");
        }
        if (last_changes_ != nullptr) {
            const char* tuples = PQcmdTuples(result_);
            *last_changes_ = (tuples == nullptr || *tuples == '\0') ? 0 : std::strtoll(tuples, nullptr, 10);
        }
        row_ = -1;
        executed_ = true;
    }

    PGconn* handle_ = nullptr;
    std::string sql_;
    int param_count_ = 0;
    std::int64_t* last_changes_ = nullptr;

    std::vector<Param> params_;
    std::vector<bool> bound_;

    PGresult* result_ = nullptr;
    int row_ = -1;
    bool executed_ = false;
};

class PostgresDatabase final : public Database {
   public:
    explicit PostgresDatabase(const std::string& dsn) {
        const Dsn parsed = parse_postgres_dsn(dsn);
        const std::string port = std::to_string(parsed.port);

        std::vector<const char*> keywords = {"host",       "port",       "dbname",
                                             "user",       "password",   "connect_timeout",
                                             "client_encoding", "application_name"};
        std::vector<const char*> values = {parsed.host.c_str(), port.c_str(),
                                           parsed.database.c_str(), parsed.user.c_str(),
                                           parsed.password.c_str(), "10",
                                           "UTF8",       "smart-http-auth"};
        if (!parsed.sslmode.empty()) {
            keywords.push_back("sslmode");
            values.push_back(parsed.sslmode.c_str());
        }
        keywords.push_back(nullptr);
        values.push_back(nullptr);

        handle_ = PQconnectdbParams(keywords.data(), values.data(), 0);
        if (handle_ == nullptr) {
            throw Error("postgres connect: out of memory");
        }
        if (PQstatus(handle_) != CONNECTION_OK) {
            const std::string message = PQerrorMessage(handle_);
            PQfinish(handle_);
            handle_ = nullptr;
            throw Error("postgres connect to " + parsed.host + ":" + port + "/" +
                        parsed.database + ": " + message);
        }

        // NOTICE output is not actionable; keep the log free of DDL chatter.
        exec("SET client_min_messages = warning");

        if (!parsed.schema.empty()) {
            // The schema name is validated as a plain identifier before it is
            // quoted here; it can never contain SQL syntax.
            if (parsed.create_schema) {
                exec("CREATE SCHEMA IF NOT EXISTS \"" + parsed.schema + "\"");
            }
            exec("SET search_path TO \"" + parsed.schema + "\"");
        }
    }

    ~PostgresDatabase() override {
        if (handle_ != nullptr) {
            PQfinish(handle_);
        }
    }

    Dialect dialect() const override { return Dialect::Postgres; }

    std::unique_ptr<Statement> prepare(std::string_view sql) override {
        int count = 0;
        const std::string translated = translate_placeholders(sql, &count);
        return std::make_unique<PostgresStatement>(handle_, translated, count, &changes_);
    }

    void exec(std::string_view sql) override {
        PGresult* result = PQexec(handle_, std::string(sql).c_str());
        if (result == nullptr) {
            throw_postgres(handle_, nullptr, "postgres query");
        }
        const ExecStatusType status = PQresultStatus(result);
        if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK) {
            const std::string message = PQresultErrorMessage(result);
            PQclear(result);
            throw Error(std::string("postgres query: ") + message);
        }
        const char* tuples = PQcmdTuples(result);
        changes_ = (tuples == nullptr || *tuples == '\0') ? 0 : std::strtoll(tuples, nullptr, 10);
        PQclear(result);
    }

    std::int64_t last_insert_rowid() override {
        // This schema uses application-generated text ids; nothing relies on a
        // database sequence.
        return 0;
    }

    std::int64_t changes() override { return changes_; }

    void begin() override { exec("BEGIN"); }
    void commit() override { exec("COMMIT"); }
    void rollback() override { exec("ROLLBACK"); }

   private:
    PGconn* handle_ = nullptr;
    std::int64_t changes_ = 0;
};

}  // namespace

std::unique_ptr<Database> open_postgres(const std::string& dsn) {
    return std::make_unique<PostgresDatabase>(dsn);
}

}  // namespace sha::db
