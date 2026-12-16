// SPDX-License-Identifier: GPL-3.0-or-later
#include "users.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <utility>

#include "store_users.hpp"

namespace sha::users {

namespace {

using Record = std::vector<std::string>;

std::string trim(std::string_view value) {
    std::size_t begin = 0;
    std::size_t end = value.size();
    const auto is_space = [](char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (begin < end && is_space(value[begin])) {
        ++begin;
    }
    while (end > begin && is_space(value[end - 1])) {
        --end;
    }
    return std::string(value.substr(begin, end - begin));
}

std::vector<std::string> split(std::string_view value, char separator) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= value.size()) {
        const std::size_t found = value.find(separator, start);
        const std::size_t end = found == std::string_view::npos ? value.size() : found;
        std::string part = trim(value.substr(start, end - start));
        if (!part.empty()) {
            parts.push_back(std::move(part));
        }
        if (found == std::string_view::npos) {
            break;
        }
        start = found + 1;
    }
    return parts;
}

std::vector<Record> parse_csv(std::string_view content) {
    std::vector<Record> records;
    Record record;
    std::string field;
    bool in_quotes = false;
    bool field_started = false;

    for (std::size_t i = 0; i < content.size(); ++i) {
        const char c = content[i];

        if (in_quotes) {
            if (c == '"') {
                if (i + 1 < content.size() && content[i + 1] == '"') {
                    field.push_back('"');
                    ++i;
                } else {
                    in_quotes = false;
                }
            } else {
                field.push_back(c);
            }
            continue;
        }

        if (c == '"' && !field_started) {
            in_quotes = true;
            field_started = true;
            continue;
        }
        if (c == ',') {
            record.push_back(std::move(field));
            field.clear();
            field_started = false;
            continue;
        }
        if (c == '\n') {
            record.push_back(std::move(field));
            field.clear();
            field_started = false;
            records.push_back(std::move(record));
            record.clear();
            continue;
        }
        if (c == '\r') {
            if (i + 1 < content.size() && content[i + 1] == '\n') {
                continue;
            }
            field.push_back(c);
            continue;
        }
        field.push_back(c);
        field_started = true;
    }

    if (in_quotes) {
        throw UserSourceError("unterminated quoted CSV field");
    }
    if (!field.empty() || !record.empty()) {
        record.push_back(std::move(field));
        records.push_back(std::move(record));
    }
    return records;
}

bool parse_disabled(std::string_view value) {
    const std::string lower = lowercase_ascii(trim(value));
    if (lower.empty()) {
        return false;
    }
    return lower == "1" || lower == "true" || lower == "yes" || lower == "on" ||
           lower == "disabled";
}

struct Loaded {
    std::unordered_map<std::string, User> users;
    std::vector<User> ordered;
};

class MemorySource final : public UserSource {
   public:
    explicit MemorySource(std::vector<User> users) : ordered_(std::move(users)) {
        for (const User& user : ordered_) {
            users_.emplace(user.username_lower, user);
        }
    }

    std::optional<User> find(std::string_view username_lower) const override {
        const auto it = users_.find(lowercase_ascii(username_lower));
        if (it == users_.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    std::vector<User> list() const override { return ordered_; }

   private:
    std::unordered_map<std::string, User> users_;
    std::vector<User> ordered_;
};

class FileSource final : public UserSource {
   public:
    FileSource(std::string path, bool csv, std::map<std::string, std::string> columns)
        : path_(std::move(path)), csv_(csv), columns_(std::move(columns)) {
        reload();
    }

    std::optional<User> find(std::string_view username_lower) const override {
        const std::string key = lowercase_ascii(username_lower);
        std::shared_lock lock(mutex_);
        const auto it = users_.find(key);
        if (it == users_.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    std::vector<User> list() const override {
        std::shared_lock lock(mutex_);
        return ordered_;
    }

    void reload_if_changed() override {
        std::error_code error;
        const auto mtime = std::filesystem::last_write_time(path_, error);
        if (error) {
            set_error("cannot stat " + path_ + ": " + error.message());
            return;
        }
        // Some filesystems only expose whole-second mtimes. An in-place edit
        // within the same second would otherwise be skipped, so the size is
        // part of the cheap change check as well.
        const std::uintmax_t size = std::filesystem::file_size(path_, error);
        if (error) {
            set_error("cannot stat " + path_ + ": " + error.message());
            return;
        }
        {
            std::shared_lock lock(mutex_);
            if (mtime == mtime_ && size == size_) {
                return;
            }
        }
        try {
            reload();
        } catch (const UserSourceError& failure) {
            set_error(failure.what());
        }
    }

    std::optional<std::string> last_error() const override {
        std::shared_lock lock(mutex_);
        return last_error_;
    }

   private:
    void reload() {
        std::ifstream input(path_, std::ios::binary);
        if (!input) {
            throw UserSourceError("cannot open " + path_);
        }
        std::ostringstream buffer;
        buffer << input.rdbuf();
        const std::string content = buffer.str();

        std::error_code error;
        const auto mtime = std::filesystem::last_write_time(path_, error);
        std::uintmax_t size = 0;
        if (!error) {
            size = std::filesystem::file_size(path_, error);
        }

        Loaded loaded = csv_ ? parse_csv_content(content) : parse_txt_content(content);

        std::unique_lock lock(mutex_);
        users_ = std::move(loaded.users);
        ordered_ = std::move(loaded.ordered);
        if (error) {
            mtime_ = std::filesystem::file_time_type{};
            size_ = 0;
        } else {
            mtime_ = mtime;
            size_ = size;
        }
        last_error_.reset();
    }

    void set_error(std::string message) {
        std::unique_lock lock(mutex_);
        last_error_ = std::move(message);
    }

    User make_user(std::string username, std::string hash) const {
        User user;
        user.username = std::move(username);
        user.username_lower = lowercase_ascii(user.username);
        user.id = user.username_lower;
        user.password_hash = std::move(hash);
        return user;
    }

    void insert(Loaded& loaded, User user, const std::string& location) const {
        if (user.username_lower.empty()) {
            throw UserSourceError(path_ + ": " + location + ": empty username");
        }
        if (user.password_hash.empty()) {
            throw UserSourceError(path_ + ": " + location + ": user " + user.username +
                                  " has no password hash");
        }
        if (loaded.users.count(user.username_lower) != 0) {
            throw UserSourceError(path_ + ": " + location + ": duplicate username " +
                                  user.username);
        }
        loaded.ordered.push_back(user);
        loaded.users.emplace(user.username_lower, std::move(user));
    }

    Loaded parse_csv_content(std::string_view content) const {
        const std::vector<Record> records = parse_csv(content);
        if (records.empty()) {
            throw UserSourceError(path_ + ": file is empty");
        }

        std::unordered_map<std::string, std::size_t> header;
        for (std::size_t i = 0; i < records.front().size(); ++i) {
            header.emplace(trim(records.front()[i]), i);
        }

        const auto column = [&](std::string_view logical) -> std::optional<std::size_t> {
            std::string name(logical);
            const auto mapped = columns_.find(name);
            if (mapped != columns_.end()) {
                name = mapped->second;
            }
            const auto found = header.find(name);
            if (found == header.end()) {
                return std::nullopt;
            }
            return found->second;
        };

        const auto username_column = column("username");
        if (!username_column.has_value()) {
            throw UserSourceError(path_ + ": missing username column");
        }
        const auto password_column = column("password");
        if (!password_column.has_value()) {
            throw UserSourceError(path_ + ": missing password column");
        }
        const auto groups_column = column("groups");
        const auto email_column = column("email");
        const auto disabled_column = column("disabled");

        Loaded loaded;
        for (std::size_t row = 1; row < records.size(); ++row) {
            const Record& fields = records[row];
            if (fields.size() == 1 && trim(fields.front()).empty()) {
                continue;  // blank line
            }
            const auto cell = [&](std::optional<std::size_t> index) -> std::string {
                if (!index.has_value() || *index >= fields.size()) {
                    return {};
                }
                return trim(fields[*index]);
            };

            const std::string username = cell(username_column);
            if (username.empty()) {
                continue;
            }

            User user = make_user(username, cell(password_column));
            user.email = cell(email_column);
            user.disabled = disabled_column.has_value() && parse_disabled(cell(disabled_column));
            if (groups_column.has_value()) {
                user.groups = split(cell(groups_column), ';');
            }
            insert(loaded, std::move(user), "row " + std::to_string(row + 1));
        }
        return loaded;
    }

    Loaded parse_txt_content(std::string_view content) const {
        Loaded loaded;
        std::size_t line_number = 0;
        std::size_t start = 0;

        while (start <= content.size()) {
            const std::size_t newline = content.find('\n', start);
            const std::size_t end =
                newline == std::string_view::npos ? content.size() : newline;
            ++line_number;

            const std::string line = trim(content.substr(start, end - start));
            if (!line.empty() && line.front() != '#') {
                const std::size_t first = line.find(':');
                if (first == std::string::npos) {
                    throw UserSourceError(path_ + ": line " + std::to_string(line_number) +
                                          ": expected username:hash");
                }
                const std::size_t second = line.find(':', first + 1);

                const std::string username = trim(std::string_view(line).substr(0, first));
                const std::string hash =
                    trim(std::string_view(line).substr(first + 1,
                                                       second == std::string::npos
                                                           ? std::string::npos
                                                           : second - first - 1));

                User user = make_user(username, hash);
                if (second != std::string::npos) {
                    user.groups = split(std::string_view(line).substr(second + 1), ',');
                }
                insert(loaded, std::move(user),
                       "line " + std::to_string(line_number));
            }

            if (newline == std::string_view::npos) {
                break;
            }
            start = newline + 1;
        }
        return loaded;
    }

    std::string path_;
    bool csv_ = false;
    std::map<std::string, std::string> columns_;

    mutable std::shared_mutex mutex_;
    std::unordered_map<std::string, User> users_;
    std::vector<User> ordered_;
    std::filesystem::file_time_type mtime_{};
    std::uintmax_t size_ = 0;
    std::optional<std::string> last_error_;
};

}  // namespace

std::string lowercase_ascii(std::string_view value) {
    std::string out(value);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

std::unique_ptr<UserSource> make_csv_source(
    const std::string& path, const std::map<std::string, std::string>& columns) {
    return std::make_unique<FileSource>(path, true, columns);
}

std::unique_ptr<UserSource> make_txt_source(const std::string& path) {
    return std::make_unique<FileSource>(path, false, std::map<std::string, std::string>{});
}

std::unique_ptr<UserSource> make_source(const config::Namespace& ns) {
    switch (ns.store) {
        case config::Store::Csv:
            return make_csv_source(ns.path, ns.columns);
        case config::Store::Txt:
            return make_txt_source(ns.path);
        case config::Store::Inline: {
            if (!ns.inline_user.has_value()) {
                throw UserSourceError("namespace " + ns.name +
                                      ": inline store without user credentials");
            }
            const config::InlineUser& inline_user = *ns.inline_user;
            User user;
            user.username = inline_user.username;
            user.username_lower = lowercase_ascii(user.username);
            user.id = user.username_lower;
            user.password_hash = inline_user.password_hash;
            user.groups = inline_user.groups;
            std::vector<User> users;
            users.push_back(std::move(user));
            return std::make_unique<MemorySource>(std::move(users));
        }
        case config::Store::Sqlite:
        case config::Store::Mysql:
        case config::Store::Postgres:
            return store::open_user_store(ns);
    }
    throw UserSourceError("namespace " + ns.name + ": unknown store");
}

}  // namespace sha::users
