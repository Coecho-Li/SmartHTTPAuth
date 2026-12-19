// SPDX-License-Identifier: GPL-3.0-or-later
#include "admin.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>

#include <toml++/toml.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "crypto.hpp"
#include "metrics.hpp"
#include "store_system.hpp"
#include "store_users.hpp"
#include "time_util.hpp"

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;

namespace fs = std::filesystem;

namespace sha::admin {

namespace {

constexpr std::size_t kBodyLimit = 2 * 1024 * 1024;

using Form = std::vector<std::pair<std::string, std::string>>;

std::string escape(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (const char raw : value) {
        switch (raw) {
            case '&':
                out += "&amp;";
                break;
            case '<':
                out += "&lt;";
                break;
            case '>':
                out += "&gt;";
                break;
            case '"':
                out += "&quot;";
                break;
            case '\'':
                out += "&#39;";
                break;
            default:
                out.push_back(raw);
        }
    }
    return out;
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

std::string percent_decode(std::string_view text, bool plus_is_space) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '%' && i + 2 < text.size()) {
            const int high = hex_value(text[i + 1]);
            const int low = hex_value(text[i + 2]);
            if (high >= 0 && low >= 0) {
                out.push_back(static_cast<char>((high << 4) | low));
                i += 2;
                continue;
            }
        }
        if (c == '+' && plus_is_space) {
            out.push_back(' ');
            continue;
        }
        out.push_back(c);
    }
    return out;
}

std::string url_encode(std::string_view value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size());
    for (const char raw : value) {
        const auto c = static_cast<unsigned char>(raw);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

Form parse_form(std::string_view body) {
    Form form;
    std::size_t start = 0;
    while (start <= body.size()) {
        const std::size_t end = body.find('&', start);
        const std::string_view pair =
            body.substr(start, end == std::string_view::npos ? std::string_view::npos
                                                             : end - start);
        if (!pair.empty()) {
            const std::size_t equals = pair.find('=');
            if (equals == std::string_view::npos) {
                form.emplace_back(percent_decode(pair, true), std::string());
            } else {
                form.emplace_back(percent_decode(pair.substr(0, equals), true),
                                  percent_decode(pair.substr(equals + 1), true));
            }
        }
        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
    return form;
}

std::string form_value(const Form& form, std::string_view name) {
    for (const auto& [key, value] : form) {
        if (key == name) {
            return value;
        }
    }
    return {};
}

std::string join(const std::vector<std::string>& values, std::string_view separator) {
    std::string out;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) {
            out += separator;
        }
        out += values[i];
    }
    return out;
}

std::string format_time(std::int64_t ms) {
    if (ms <= 0) {
        return "-";
    }
    const std::time_t seconds = static_cast<std::time_t>(ms / 1000);
    std::tm parts{};
    ::gmtime_r(&seconds, &parts);
    char buffer[32];
    ::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", &parts);
    return buffer;
}

std::string layout(std::string_view title, std::string_view notice, std::string_view error,
                   std::string_view body) {
    std::string html = "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">";
    html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
    html += "<title>" + escape(title) + " - SmartHTTPAuth</title><style>";
    html += "body{font:14px/1.5 system-ui,sans-serif;margin:0;background:#f5f6f8;color:#222}";
    html += "header{background:#1f2933;color:#fff;padding:10px 18px;display:flex;gap:18px;align-items:center}";
    html += "header a{color:#dbe4ec;text-decoration:none}header a:hover{color:#fff}";
    html += "header strong{color:#fff}main{padding:18px;max-width:1100px}";
    html += "table{border-collapse:collapse;background:#fff;width:100%;margin:10px 0}";
    html += "th,td{border:1px solid #d7dbe0;padding:6px 8px;text-align:left;vertical-align:top}";
    html += "th{background:#eef1f4}";
    html += ".notice{background:#e7f5ea;border:1px solid #9bd0a8;padding:8px 10px;margin:8px 0}";
    html += ".error{background:#fdecec;border:1px solid #e5a3a3;padding:8px 10px;margin:8px 0}";
    html += "form.inline{display:inline}muted{color:#666}";
    html += "input[type=text],input[type=password]{padding:4px 6px;border:1px solid #c3c9d0}";
    html += "textarea{width:100%;height:420px;font:13px/1.45 ui-monospace,monospace;border:1px solid #c3c9d0}";
    html += "button{padding:4px 10px;margin-right:4px;border:1px solid #9aa4b0;background:#fff;cursor:pointer}";
    html += "button.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}";
    html += "</style></head><body><header><strong>SmartHTTPAuth 管理端</strong>";
    html += "<a href=\"/\">总览</a><a href=\"/sessions\">会话</a><a href=\"/users\">用户</a>";
    html += "<a href=\"/audit\">审计</a><a href=\"/config\">配置</a></header><main>";
    if (!notice.empty()) {
        html += "<div class=\"notice\">" + escape(notice) + "</div>";
    }
    if (!error.empty()) {
        html += "<div class=\"error\">" + escape(error) + "</div>";
    }
    html += body;
    html += "</main></body></html>";
    return html;
}

http::response<http::string_body> make_response(http::status status, unsigned version,
                                                std::string body,
                                                std::string_view content_type) {
    http::response<http::string_body> response{status, version};
    response.set(http::field::content_type, content_type);
    response.set(http::field::server, "smart-http-auth-admin");
    response.set("X-Frame-Options", "DENY");
    response.set("X-Content-Type-Options", "nosniff");
    response.set("Referrer-Policy", "no-referrer");
    response.set("Content-Security-Policy",
                 "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
    response.set(http::field::cache_control, "no-store");
    response.body() = std::move(body);
    response.keep_alive(false);
    response.prepare_payload();
    return response;
}

http::response<http::string_body> page(unsigned version, std::string_view title,
                                       std::string_view notice, std::string_view error,
                                       std::string_view body) {
    return make_response(http::status::ok, version, layout(title, notice, error, body),
                         "text/html; charset=utf-8");
}

http::response<http::string_body> error_page(unsigned version, http::status status,
                                             std::string_view message) {
    return make_response(status, version, layout("错误", "", message, "<p>请求失败。</p>"),
                         "text/html; charset=utf-8");
}

bool host_allowed(std::string_view host) {
    std::string name(host);
    if (name.empty()) {
        return false;
    }
    if (name.front() == '[') {
        const std::size_t close = name.find(']');
        if (close == std::string::npos) {
            return false;
        }
        name = name.substr(1, close - 1);
    } else {
        const std::size_t colon = name.rfind(':');
        if (colon != std::string::npos) {
            name = name.substr(0, colon);
        }
    }
    return name == "127.0.0.1" || name == "localhost" || name == "::1";
}

// Splits `host:port` / `tcp:host:port`; returns false when malformed.
bool parse_listen(std::string_view listen, std::string* host, unsigned short* port) {
    std::string text(listen);
    if (text.rfind("tcp:", 0) == 0) {
        text = text.substr(4);
    }
    std::string address = text;
    if (!address.empty() && address.front() == '[') {
        const std::size_t close = address.find(']');
        if (close == std::string::npos) {
            return false;
        }
        *host = address.substr(1, close - 1);
        if (close + 1 >= address.size() || address[close + 1] != ':') {
            return false;
        }
        address = address.substr(close + 2);
    } else {
        const std::size_t colon = address.rfind(':');
        if (colon == std::string::npos) {
            return false;
        }
        *host = address.substr(0, colon);
        address = address.substr(colon + 1);
    }
    if (*host == "localhost") {
        *host = "127.0.0.1";
    }
    try {
        *port = static_cast<unsigned short>(std::stoul(address));
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

std::optional<fs::path> resolve_editable(const fs::path& main_path, const fs::path& sites_dir,
                                         const std::string& requested, std::string* error) {
    std::error_code code;
    const fs::path canonical_requested = fs::weakly_canonical(requested, code);
    if (code) {
        *error = "无法解析路径: " + requested;
        return std::nullopt;
    }
    const fs::path canonical_main = fs::weakly_canonical(main_path, code);
    if (!code && canonical_requested == canonical_main) {
        return canonical_requested;
    }
    const fs::path canonical_sites = fs::weakly_canonical(sites_dir, code);
    if (!code && canonical_requested.parent_path() == canonical_sites &&
        canonical_requested.extension() == ".toml") {
        return canonical_requested;
    }
    *error = "只允许编辑主配置或 sites.d/*.toml: " + requested;
    return std::nullopt;
}

struct Validation {
    bool ok = false;
    std::vector<std::string> messages;
};

// Validates `content` as if it were already written to `target`. Site files are
// checked together with their siblings, so duplicate id/host errors surface.
Validation validate_content(const fs::path& main_path, const fs::path& sites_dir,
                            const fs::path& target, const std::string& content) {
    Validation result;
    std::error_code code;
    const fs::path sandbox =
        fs::temp_directory_path(code) / ("sha-admin-" + crypto::random_token(8));
    if (code) {
        result.messages.push_back("cannot create a temp directory");
        return result;
    }
    const fs::path sandbox_sites = sandbox / "sites.d";

    try {
        fs::create_directories(sandbox_sites, code);
        if (code) {
            throw std::runtime_error("cannot create " + sandbox_sites.string());
        }

        const bool target_is_main = fs::weakly_canonical(target, code) ==
                                    fs::weakly_canonical(main_path, code);
        const fs::path sandbox_main = sandbox / main_path.filename();
        const fs::path canonical_target = fs::weakly_canonical(target, code);

        for (const auto& entry : fs::directory_iterator(sites_dir, code)) {
            if (code || !entry.is_regular_file() || entry.path().extension() != ".toml") {
                continue;
            }
            if (fs::weakly_canonical(entry.path(), code) == canonical_target) {
                continue;
            }
            fs::copy_file(entry.path(), sandbox_sites / entry.path().filename(),
                          fs::copy_options::overwrite_existing, code);
            if (code) {
                throw std::runtime_error("cannot copy " + entry.path().string());
            }
        }

        if (!target_is_main) {
            if (target.parent_path() != sites_dir) {
                result.messages.push_back("site file is outside sites.d");
                fs::remove_all(sandbox, code);
                return result;
            }
            fs::copy_file(main_path, sandbox_main, fs::copy_options::overwrite_existing, code);
            if (code) {
                throw std::runtime_error("cannot copy the main config");
            }
            std::ofstream out(sandbox_sites / target.filename(), std::ios::binary | std::ios::trunc);
            out << content;
            out.close();
            if (!out) {
                throw std::runtime_error("cannot write the sandbox site file");
            }
        } else {
            std::ofstream out(sandbox_main, std::ios::binary | std::ios::trunc);
            out << content;
            out.close();
            if (!out) {
                throw std::runtime_error("cannot write the sandbox main config");
            }
        }

        try {
            (void)config::load_config(sandbox_main.string(), sandbox_sites.string());
            result.ok = true;
        } catch (const config::ConfigError& failure) {
            for (const auto& message : failure.messages()) {
                result.messages.push_back(message);
            }
        }
    } catch (const std::exception& failure) {
        result.messages.push_back(failure.what());
    }

    fs::remove_all(sandbox, code);
    return result;
}

bool write_config_file(const fs::path& path, std::string_view content, std::string* error) {
    struct stat info {};
    mode_t mode = 0640;
    if (::stat(path.c_str(), &info) == 0) {
        mode = info.st_mode & 0777;
    }

    const fs::path temporary = path.string() + ".tmp";
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        *error = "cannot create " + temporary.string() + ": " + std::strerror(errno);
        return false;
    }
    std::size_t written = 0;
    while (written < content.size()) {
        const ssize_t count = ::write(fd, content.data() + written, content.size() - written);
        if (count <= 0) {
            *error = std::string("cannot write ") + temporary.string() + ": " +
                     std::strerror(errno);
            ::close(fd);
            ::unlink(temporary.c_str());
            return false;
        }
        written += static_cast<std::size_t>(count);
    }
    ::fsync(fd);
    ::close(fd);
    if (::chmod(temporary.c_str(), mode) != 0) {
        *error = std::string("cannot chmod ") + temporary.string() + ": " +
                 std::strerror(errno);
        ::unlink(temporary.c_str());
        return false;
    }
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        *error = std::string("cannot replace ") + path.string() + ": " + std::strerror(errno);
        ::unlink(temporary.c_str());
        return false;
    }
    return true;
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + path.string());
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

// Stable textual form of a TOML node, independent of how it was spelled in the
// file (quoted vs. bare keys, whitespace, inline comments). Table iteration is
// insertion-ordered by source, so values are compared structurally.
std::string node_text(const toml::node& node);

std::string date_text(const toml::date& value) {
    return std::to_string(value.year) + "-" + std::to_string(value.month) + "-" +
           std::to_string(value.day);
}

std::string time_text(const toml::time& value) {
    return std::to_string(value.hour) + ":" + std::to_string(value.minute) + ":" +
           std::to_string(value.second) + "." + std::to_string(value.nanosecond);
}

std::string node_text(const toml::node& node) {
    switch (node.type()) {
        case toml::node_type::none:
            return {};
        case toml::node_type::table: {
            std::string out = "{";
            for (auto&& [key, value] : *node.as_table()) {
                out += std::string(key.str());
                out += '=';
                out += node_text(value);
                out += ';';
            }
            out += '}';
            return out;
        }
        case toml::node_type::array: {
            std::string out = "[";
            for (const toml::node& value : *node.as_array()) {
                out += node_text(value);
                out += ',';
            }
            out += ']';
            return out;
        }
        case toml::node_type::string:
            return "s:" + node.as_string()->get();
        case toml::node_type::integer:
            return "i:" + std::to_string(node.as_integer()->get());
        case toml::node_type::floating_point: {
            std::ostringstream stream;
            stream << node.as_floating_point()->get();
            return "f:" + stream.str();
        }
        case toml::node_type::boolean:
            return node.as_boolean()->get() ? "b:1" : "b:0";
        case toml::node_type::date:
            return "d:" + date_text(node.as_date()->get());
        case toml::node_type::time:
            return "t:" + time_text(node.as_time()->get());
        case toml::node_type::date_time: {
            const toml::date_time& value = node.as_date_time()->get();
            return "dt:" + date_text(value.date) + "T" + time_text(value.time);
        }
    }
    return {};
}

// Keys that change where the service writes files, which addresses it binds,
// or which credential it accepts. Letting the console edit them turns a
// loopback form into "write/execute as the service user" (for example
// `[audit] file` or `[server] data_dir`).
void collect_sensitive(const toml::table& root, std::map<std::string, std::string>* out) {
    const auto record = [&](std::string path, const toml::node* node) {
        if (node == nullptr) {
            return;
        }
        (*out)[std::move(path)] = node_text(*node);
    };
    const auto section = [&](std::string_view name) -> const toml::table* {
        const toml::node* node = root.get(name);
        return node == nullptr ? nullptr : node->as_table();
    };
    if (const toml::table* server = section("server")) {
        for (const char* key : {"listen", "admin_listen", "admin_token", "admin_allow_remote",
                                "admin_allow_sensitive_changes", "data_dir", "sites_dir"}) {
            record(std::string("server.") + key, server->get(key));
        }
    }
    if (const toml::table* system = section("system")) {
        record("system.dsn", system->get("dsn"));
        record("system.driver", system->get("driver"));
    }
    if (const toml::table* ticket = section("ticket")) {
        record("ticket.key", ticket->get("key"));
    }
    if (const toml::table* audit = section("audit")) {
        record("audit.file", audit->get("file"));
    }
    if (const toml::table* namespaces = section("namespaces")) {
        for (auto&& [name, node] : *namespaces) {
            const toml::table* ns = node.as_table();
            if (ns == nullptr) {
                continue;
            }
            const std::string prefix = "namespaces." + std::string(name.str()) + ".";
            for (const char* key : {"dsn", "path", "driver", "type"}) {
                record(prefix + key, ns->get(key));
            }
        }
    }
}

// Returns the first sensitive key whose value is added, removed or changed.
// Parsed with the same TOML library as the config loader, so quoted/dotted
// keys and inline comments cannot hide a sensitive edit.
std::optional<std::string> sensitive_change(std::string_view before,
                                            std::string_view after) {
    std::map<std::string, std::string> new_values;
    try {
        const toml::table parsed = toml::parse(after);
        collect_sensitive(parsed, &new_values);
    } catch (const std::exception&) {
        // The content is not valid TOML; validation reports that separately.
        return std::nullopt;
    }
    std::map<std::string, std::string> old_values;
    try {
        const toml::table parsed = toml::parse(before);
        collect_sensitive(parsed, &old_values);
    } catch (const std::exception&) {
        // No readable current file: treat every sensitive key as new.
    }
    for (const auto& [key, value] : new_values) {
        const auto it = old_values.find(key);
        if (it == old_values.end() || it->second != value) {
            return key;
        }
    }
    for (const auto& [key, value] : old_values) {
        (void)value;
        if (new_values.find(key) == new_values.end()) {
            return key;
        }
    }
    return std::nullopt;
}

http::response<http::string_body> redirect_with_message(std::string path, std::string_view notice,
                                                        std::string_view error, unsigned version) {
    std::string location = std::move(path);
    char separator = location.find('?') == std::string::npos ? '?' : '&';
    if (!notice.empty()) {
        location += separator;
        location += "notice=" + url_encode(notice);
        separator = '&';
    }
    if (!error.empty()) {
        location += separator;
        location += "error=" + url_encode(error);
    }
    http::response<http::string_body> response{http::status::see_other, version};
    response.set(http::field::location, location);
    response.set(http::field::server, "smart-http-auth-admin");
    response.set(http::field::cache_control, "no-store");
    response.body() = "redirecting";
    response.prepare_payload();
    return response;
}

}  // namespace

bool is_loopback_listen(std::string_view listen) {
    std::string host;
    unsigned short port = 0;
    if (!parse_listen(listen, &host, &port)) {
        return false;
    }
    return host == "127.0.0.1" || host == "::1";
}

class Server::Impl {
   public:
    Impl(runtime::Manager& manager, std::string listen, std::string token,
         bool allow_sensitive_changes)
        : manager_(manager),
          listen_(std::move(listen)),
          token_(std::move(token)),
          allow_sensitive_changes_(allow_sensitive_changes) {
        std::string host;
        unsigned short port = 0;
        if (!parse_listen(listen_, &host, &port)) {
            throw std::runtime_error("admin_listen must be host:port, got " + listen_);
        }
        const tcp::endpoint endpoint(net::ip::make_address(host), port);
        acceptor_ = std::make_unique<tcp::acceptor>(ioc_);
        acceptor_->open(endpoint.protocol());
        acceptor_->set_option(net::socket_base::reuse_address(true));
        acceptor_->bind(endpoint);
        acceptor_->listen(net::socket_base::max_listen_connections);
        const tcp::endpoint local = acceptor_->local_endpoint();
        bound_ = "tcp:" + local.address().to_string() + ":" + std::to_string(local.port());

        // The config layer refuses this combination already; keep the check
        // here as well so the console cannot be constructed insecurely.
        if (!is_loopback_listen(listen_) && token_.empty()) {
            throw std::runtime_error(
                "the admin console needs server.admin_token when it listens on a non-loopback "
                "address");
        }
        if (!is_loopback_listen(listen_)) {
            audit("admin.listen", "warning", "non-loopback admin listener " + bound_);
        }
        accept_next();
    }

    void run() { ioc_.run(); }

    void stop() {
        if (acceptor_) {
            beast::error_code ignored;
            acceptor_->close(ignored);
        }
        ioc_.stop();
    }

    const std::string& bound() const { return bound_; }

    void accept_next();

    void audit(std::string_view event, std::string_view outcome, std::string_view detail) {
        try {
            sha::store::AuditEntry entry;
            entry.id = crypto::random_token(12);
            entry.ts = now_ms();
            entry.event = std::string(event);
            entry.outcome = std::string(outcome);
            entry.detail = std::string(detail);
            manager_.service()->system().append_audit(entry);
        } catch (const std::exception&) {
            // Auditing must not take the console down.
        }
    }

    http::response<http::string_body> handle(const http::request<http::string_body>& request,
                                             bool peer_is_loopback);

   private:
    class Session;

    std::string dashboard();
    std::string sessions_page();
    std::string users_page();
    std::string audit_page();
    std::string config_page();
    std::string edit_page(const fs::path& file, const std::string& content);
    http::response<http::string_body> confirm_page(unsigned version, const std::string& action,
                                                   const Form& fields,
                                                   const std::string& prompt);

    runtime::Manager& manager_;
    std::string listen_;
    std::string token_;
    bool allow_sensitive_changes_ = false;
    net::io_context ioc_{1};
    std::unique_ptr<tcp::acceptor> acceptor_;
    std::string bound_;
};

class Server::Impl::Session : public std::enable_shared_from_this<Server::Impl::Session> {
   public:
    Session(tcp::socket socket, Impl& impl) : socket_(std::move(socket)), impl_(impl) {}

    void start() { do_read(); }

   private:
    void do_read() {
        parser_.emplace();
        parser_->body_limit(kBodyLimit);
        http::async_read(socket_, buffer_, *parser_,
                         [self = shared_from_this()](beast::error_code error, std::size_t) {
                             self->on_read(error);
                         });
    }

    void on_read(beast::error_code error) {
        if (error) {
            return;
        }
        request_ = parser_->release();
        bool peer_is_loopback = false;
        {
            beast::error_code peer_error;
            const auto endpoint = socket_.remote_endpoint(peer_error);
            peer_is_loopback = !peer_error && endpoint.address().is_loopback();
        }
        http::response<http::string_body> response;
        try {
            response = impl_.handle(request_, peer_is_loopback);
        } catch (const std::exception& failure) {
            response = error_page(request_.version(), http::status::internal_server_error,
                                  failure.what());
        }
        metrics::record_http(static_cast<unsigned>(response.result_int()));
        response_ = std::make_shared<http::response<http::string_body>>(std::move(response));
        http::async_write(socket_, *response_,
                          [self = shared_from_this()](beast::error_code write_error,
                                                      std::size_t) {
                              self->on_write(write_error);
                          });
    }

    void on_write(beast::error_code error) {
        beast::error_code ignored;
        socket_.shutdown(tcp::socket::shutdown_both, ignored);
        socket_.close(ignored);
        (void)error;
    }

    tcp::socket socket_;
    Impl& impl_;
    beast::flat_buffer buffer_;
    std::optional<http::request_parser<http::string_body>> parser_;
    http::request<http::string_body> request_;
    std::shared_ptr<http::response<http::string_body>> response_;
};

void Server::Impl::accept_next() {
    acceptor_->async_accept([this](beast::error_code error, tcp::socket socket) {
        if (!error) {
            std::make_shared<Session>(std::move(socket), *this)->start();
        }
        if (acceptor_ && acceptor_->is_open()) {
            accept_next();
        }
    });
}

std::string Server::Impl::dashboard() {
    const auto service = manager_.service();
    const config::Config& config = service->config();

    std::string body = "<h2>总览</h2><table>";
    body += "<tr><th>配置文件</th><td>" + escape(manager_.config_path()) + "</td></tr>";
    body += "<tr><th>站点目录</th><td>" + escape(config.sites_dir) + "</td></tr>";
    body += "<tr><th>数据目录</th><td>" + escape(config.server.data_dir) + "</td></tr>";
    body += "<tr><th>认证监听</th><td>" + escape(config.server.listen) + "</td></tr>";
    body += "<tr><th>活跃会话数</th><td>" +
            std::to_string(service->system().count_sessions()) + "</td></tr>";
    body += "</table>";

    body += "<form class=\"inline\" method=\"post\" action=\"/reload\">"
            "<button class=\"primary\" type=\"submit\">重新加载配置</button></form>";
    body += "<p><muted>只会替换服务；监听地址的改动需要重启进程。</muted></p>";

    body += "<h3>站点</h3><table><tr><th>ID</th><th>模式</th><th>命名空间</th>"
            "<th>执行方式</th><th>Host</th><th>默认阈值</th></tr>";
    for (const config::Site& site : config.sites) {
        body += "<tr><td>" + escape(site.id) + "</td><td>" +
                escape(config::to_string(site.mode)) + "</td><td>" + escape(site.ns) +
                "</td><td>" + escape(config::to_string(site.enforcement)) + "</td><td>" +
                escape(join(site.hosts, ", ")) + "</td><td>" +
                std::to_string(site.policy.default_threshold) + "</td></tr>";
    }
    body += "</table>";
    return body;
}

std::string Server::Impl::sessions_page() {
    const auto service = manager_.service();
    const auto sessions = service->system().list_sessions(200);

    std::string body = "<h2>会话</h2>";
    body += "<p><muted>最近 200 条，按最后活动时间排序。</muted></p>";
    body += "<table><tr><th>ID</th><th>命名空间</th><th>站点</th><th>用户</th>"
            "<th>分值</th><th>因子</th><th>登录时间</th><th>最后活动</th><th>绝对过期</th>"
            "<th>IP</th><th></th></tr>";
    for (const auto& session : sessions) {
        body += "<tr><td>" + escape(session.id.substr(0, 12)) + "…</td><td>" +
                escape(session.ns) + "</td><td>" + escape(session.site) + "</td><td>" +
                escape(session.user_id) + "</td><td>" + std::to_string(session.score) +
                "</td><td>" + escape(session.factors) + "</td><td>" +
                escape(format_time(session.created_at)) + "</td><td>" +
                escape(format_time(session.last_seen)) + "</td><td>" +
                escape(format_time(session.absolute_exp)) + "</td><td>" + escape(session.ip) +
                "</td><td><form class=\"inline\" method=\"post\" action=\"/sessions/revoke\">"
                "<input type=\"hidden\" name=\"id\" value=\"" +
                escape(session.id) +
                "\"><button type=\"submit\">踢出</button></form></td></tr>";
    }
    body += "</table>";
    return body;
}

std::string Server::Impl::users_page() {
    const auto service = manager_.service();
    const config::Config& config = service->config();

    std::string body = "<h2>用户</h2>";
    for (const auto& [name, ns] : config.namespaces) {
        body += "<h3>" + escape(name) + " <muted>(" + escape(config::to_string(ns.store)) +
                ")</muted></h3>";
        if (ns.store != config::Store::Sqlite && ns.store != config::Store::Mysql &&
            ns.store != config::Store::Postgres) {
            body += "<p><muted>文件型命名空间为只读。</muted></p>";
            continue;
        }

        auto* store = dynamic_cast<store::SqlUserStore*>(&service->source_for(name));
        if (store == nullptr) {
            body += "<p><muted>该命名空间不支持管理操作。</muted></p>";
            continue;
        }

        body += "<table><tr><th>用户名</th><th>ID</th><th>组</th><th>状态</th>"
                "<th>操作</th></tr>";
        for (const auto& user : store->list()) {
            const std::string username = escape(user.username);
            body += "<tr><td>" + username + "</td><td>" + escape(user.id) + "</td><td>" +
                    escape(join(user.groups, ", ")) + "</td><td>" +
                    (user.disabled ? "已禁用" : "正常") +
                    "</td><td>"
                    "<form class=\"inline\" method=\"post\" action=\"/users/passwd\">"
                    "<input type=\"hidden\" name=\"ns\" value=\"" +
                    escape(name) + "\"><input type=\"hidden\" name=\"username\" value=\"" +
                    username +
                    "\"><input type=\"password\" name=\"password\" placeholder=\"新密码\">"
                    "<button type=\"submit\">改密</button></form>" +
                    (user.disabled
                         ? "<form class=\"inline\" method=\"post\" action=\"/users/enable\">"
                           "<input type=\"hidden\" name=\"ns\" value=\"" +
                               escape(name) + "\"><input type=\"hidden\" name=\"username\" value=\"" +
                               username + "\"><button type=\"submit\">启用</button></form>"
                         : "<form class=\"inline\" method=\"post\" action=\"/users/disable\">"
                           "<input type=\"hidden\" name=\"ns\" value=\"" +
                               escape(name) + "\"><input type=\"hidden\" name=\"username\" value=\"" +
                               username + "\"><button type=\"submit\">禁用</button></form>") +
                    "<form class=\"inline\" method=\"post\" action=\"/users/reset-totp\">"
                    "<input type=\"hidden\" name=\"ns\" value=\"" +
                    escape(name) + "\"><input type=\"hidden\" name=\"username\" value=\"" +
                    username + "\"><button type=\"submit\">重置 TOTP</button></form>"
                    "</td></tr>";
        }
        body += "</table>";

        body += "<form method=\"post\" action=\"/users/add\"><strong>新建用户</strong> "
                "<input type=\"hidden\" name=\"ns\" value=\"" +
                escape(name) +
                "\"> 用户名 <input type=\"text\" name=\"username\" required> 密码 "
                "<input type=\"password\" name=\"password\" required> 组（逗号分隔）"
                " <input type=\"text\" name=\"groups\"> "
                "<button class=\"primary\" type=\"submit\">创建</button></form>";
    }
    return body;
}

std::string Server::Impl::audit_page() {
    const auto service = manager_.service();
    const auto entries = service->system().recent_audit(200);

    std::string body = "<h2>审计</h2><p><muted>最近 200 条。</muted></p>";
    body += "<table><tr><th>时间</th><th>站点</th><th>命名空间</th><th>用户</th>"
            "<th>事件</th><th>结果</th><th>IP</th><th>详情</th></tr>";
    for (const auto& entry : entries) {
        body += "<tr><td>" + escape(format_time(entry.ts)) + "</td><td>" + escape(entry.site) +
                "</td><td>" + escape(entry.ns) + "</td><td>" + escape(entry.username) +
                "</td><td>" + escape(entry.event) + "</td><td>" + escape(entry.outcome) +
                "</td><td>" + escape(entry.ip) + "</td><td>" + escape(entry.detail) + "</td></tr>";
    }
    body += "</table>";
    return body;
}

std::string Server::Impl::config_page() {
    const auto service = manager_.service();
    const fs::path main_path(manager_.config_path());
    const fs::path sites_dir(service->config().sites_dir);

    std::string body = "<h2>配置</h2>";
    body += "<table><tr><th>文件</th><th></th></tr>";
    body += "<tr><td>" + escape(main_path.string()) + "</td><td><a href=\"/config/edit?file=" +
            url_encode(main_path.string()) + "\">编辑</a></td></tr>";

    std::error_code code;
    std::vector<fs::path> files;
    for (const auto& entry : fs::directory_iterator(sites_dir, code)) {
        if (entry.is_regular_file() && entry.path().extension() == ".toml") {
            files.push_back(entry.path());
        }
    }
    std::sort(files.begin(), files.end());
    for (const auto& file : files) {
        body += "<tr><td>" + escape(file.string()) + "</td><td><a href=\"/config/edit?file=" +
                url_encode(file.string()) + "\">编辑</a></td></tr>";
    }
    body += "</table>";
    return body;
}

std::string Server::Impl::edit_page(const fs::path& file, const std::string& content) {
    std::string body = "<h2>编辑 " + escape(file.string()) + "</h2>";
    body += "<form method=\"post\"><input type=\"hidden\" name=\"file\" value=\"" +
            escape(file.string()) + "\"><textarea name=\"content\">" + escape(content) +
            "</textarea><p>"
            "<button type=\"submit\" formaction=\"/config/validate\">仅校验</button>"
            "<button class=\"primary\" type=\"submit\" formaction=\"/config/save\">"
            "校验并保存</button></p></form>";
    body += "<p><muted>保存前会在沙箱中加载整份配置；校验失败不会写文件。</muted></p>";
    return body;
}

http::response<http::string_body> Server::Impl::handle(
    const http::request<http::string_body>& request, bool peer_is_loopback) {
    const unsigned version = request.version();

    // With a token, the console may be exposed beyond loopback; the token is
    // the boundary and the Host check (which only exists to stop DNS
    // rebinding) is unnecessary. Without one, only a loopback peer and a
    // loopback Host are accepted.
    if (!token_.empty()) {
        const std::string header = std::string(request[http::field::authorization]);
        const std::string expected = "Bearer " + token_;
        if (!crypto::constant_time_equal(header, expected)) {
            auto response = error_page(version, http::status::unauthorized,
                                       "a bearer token is required");
            response.set(http::field::www_authenticate, "Bearer");
            return response;
        }
    } else {
        if (!peer_is_loopback) {
            return error_page(version, http::status::forbidden,
                              "the admin console only accepts loopback connections");
        }
        if (!host_allowed(std::string(request[http::field::host]))) {
            return error_page(version, http::status::forbidden,
                              "admin console only answers requests addressed to the loopback host");
        }
    }

    // In the tokenless case the console trusts "a browser on this machine", so
    // the only thing standing between a visited web page and the admin API is
    // the same-origin check. Cross-site form posts carry an Origin that does
    // not match Host; same-origin posts and command-line clients (no Origin)
    // are accepted. With a token, a cross-site form cannot add the
    // Authorization header, so the check is unnecessary (and would wrongly
    // reject a TLS-terminating proxy that forwards an https Origin).
    if (token_.empty()) {
        const std::string origin(request["Origin"]);
        if (request.method() == http::verb::post && !origin.empty()) {
            const std::string expected = "http://" + std::string(request[http::field::host]);
            if (origin != expected) {
                return error_page(version, http::status::forbidden,
                                  "cross-site form submissions are refused");
            }
        }
    }

    const std::string target(request.target());
    const std::size_t question = target.find('?');
    const std::string path =
        target.substr(0, question == std::string::npos ? target.size() : question);
    const std::string query =
        question == std::string::npos ? std::string() : target.substr(question + 1);
    const Form form = request.method() == http::verb::post ? parse_form(request.body()) : Form{};
    const Form query_form = parse_form(query);
    const std::string notice = form_value(query_form, "notice");
    const std::string error_message = form_value(query_form, "error");

    const auto service = manager_.service();
    const fs::path main_path(manager_.config_path());
    const fs::path sites_dir(service->config().sites_dir);

    auto source = [&](const std::string& ns) -> store::SqlUserStore* {
        auto& user_source = service->source_for(ns);
        return dynamic_cast<store::SqlUserStore*>(&user_source);
    };

    try {
        if (path == "/metrics" && request.method() == http::verb::get) {
            return make_response(http::status::ok, version,
                                 metrics::render(service->system().count_sessions()),
                                 "text/plain; version=0.0.4; charset=utf-8");
        }
        if (path == "/" && request.method() == http::verb::get) {
            return page(version, "总览", notice, error_message, dashboard());
        }
        if (path == "/reload" && request.method() == http::verb::post) {
            std::string error;
            const bool ok = manager_.reload(&error);
            audit("admin.reload", ok ? "success" : "failure", error);
            return redirect_with_message("/", ok ? "配置已重新加载。" : "", ok ? "" : error,
                                         version);
        }
        if (path == "/sessions" && request.method() == http::verb::get) {
            return page(version, "会话", notice, error_message, sessions_page());
        }
        if (path == "/sessions/revoke" && request.method() == http::verb::post) {
            const std::string id = form_value(form, "id");
            if (form_value(form, "confirm") != "yes") {
                return confirm_page(version, "/sessions/revoke",
                                    {{"id", id}, {"confirm", "yes"}},
                                    "确定要踢出该会话吗？");
            }
            const bool revoked = !id.empty() && service->system().revoke_session(id);
            audit("admin.session.revoke", revoked ? "success" : "failure", id);
            return redirect_with_message("/sessions", revoked ? "会话已踢出。" : "",
                                         revoked ? "" : "找不到该会话。", version);
        }
        if (path == "/users" && request.method() == http::verb::get) {
            return page(version, "用户", notice, error_message, users_page());
        }
        if (path == "/users/add" && request.method() == http::verb::post) {
            const std::string ns = form_value(form, "ns");
            const std::string username = form_value(form, "username");
            const std::string password = form_value(form, "password");
            std::vector<std::string> groups;
            std::stringstream group_stream(form_value(form, "groups"));
            for (std::string item; std::getline(group_stream, item, ',');) {
                const std::size_t begin = item.find_first_not_of(" \t");
                const std::size_t end = item.find_last_not_of(" \t");
                if (begin != std::string::npos) {
                    groups.push_back(item.substr(begin, end - begin + 1));
                }
            }

            std::string notice;
            std::string error;
            auto* target = source(ns);
            if (target == nullptr) {
                error = "未知或只读的命名空间: " + ns;
            } else if (username.empty() || password.empty()) {
                error = "用户名和密码不能为空";
            } else {
                try {
                    const std::string id = "u-" + crypto::random_token(9);
                    if (target->create_user(id, username, crypto::hash_password(password), groups,
                                            now_ms())) {
                        notice = "已创建用户 " + username;
                        audit("admin.user.create", "success", ns + "/" + username);
                    } else {
                        error = "用户已存在: " + username;
                    }
                } catch (const std::exception& failure) {
                    error = failure.what();
                }
            }
            return redirect_with_message("/users", notice, error, version);
        }
        if ((path == "/users/passwd" || path == "/users/disable" || path == "/users/enable" ||
             path == "/users/reset-totp") &&
            request.method() == http::verb::post) {
            const std::string ns = form_value(form, "ns");
            const std::string username = form_value(form, "username");
            if ((path == "/users/disable" || path == "/users/reset-totp") &&
                form_value(form, "confirm") != "yes") {
                return confirm_page(
                    version, path,
                    {{"ns", ns}, {"username", username}, {"confirm", "yes"}},
                    path == "/users/disable" ? "确定要禁用该用户吗？现有会话不会立即失效。"
                                             : "确定要重置该用户的 TOTP 与恢复码吗？");
            }
            std::string notice;
            std::string error;

            auto* target = source(ns);
            if (target == nullptr) {
                error = "未知或只读的命名空间: " + ns;
            } else {
                try {
                    const auto user = target->find(users::lowercase_ascii(username));
                    if (!user.has_value()) {
                        error = "找不到用户: " + username;
                    } else if (path == "/users/passwd") {
                        const std::string password = form_value(form, "password");
                        if (password.size() <
                            static_cast<std::size_t>(service->config()
                                                         .namespaces.at(ns)
                                                         .password_min_length)) {
                            error = "密码太短";
                        } else if (target->set_password(user->username_lower,
                                                        crypto::hash_password(password),
                                                        now_ms())) {
                            notice = "已更新密码";
                            audit("admin.user.passwd", "success", ns + "/" + username);
                        } else {
                            error = "更新密码失败";
                        }
                    } else if (path == "/users/disable" || path == "/users/enable") {
                        const bool disabled = path == "/users/disable";
                        if (target->set_disabled(user->username_lower, disabled, now_ms())) {
                            notice = disabled ? "已禁用用户" : "已启用用户";
                            audit(disabled ? "admin.user.disable" : "admin.user.enable",
                                  "success", ns + "/" + username);
                        } else {
                            error = "更新用户状态失败";
                        }
                    } else {
                        target->delete_totp(user->id);
                        target->delete_recovery_codes(user->id);
                        notice = "已重置 TOTP 与恢复码";
                        audit("admin.user.reset_totp", "success", ns + "/" + username);
                    }
                } catch (const std::exception& failure) {
                    error = failure.what();
                }
            }
            return redirect_with_message("/users", notice, error, version);
        }
        if (path == "/audit" && request.method() == http::verb::get) {
            return page(version, "审计", notice, error_message, audit_page());
        }
        if (path == "/config" && request.method() == http::verb::get) {
            return page(version, "配置", notice, error_message, config_page());
        }
        if (path == "/config/edit" && request.method() == http::verb::get) {
            const Form query_form = parse_form(query);
            std::string error;
            const auto file =
                resolve_editable(main_path, sites_dir, form_value(query_form, "file"), &error);
            if (!file.has_value()) {
                return page(version, "配置", "", error, config_page());
            }
            try {
                return page(version, "编辑配置", notice, error_message,
                            edit_page(*file, read_file(*file)));
            } catch (const std::exception& failure) {
                return page(version, "配置", "", failure.what(), config_page());
            }
        }
        if ((path == "/config/validate" || path == "/config/save") &&
            request.method() == http::verb::post) {
            const std::string requested = form_value(form, "file");
            const std::string content = form_value(form, "content");
            std::string error;
            const auto file = resolve_editable(main_path, sites_dir, requested, &error);
            if (!file.has_value()) {
                return page(version, "配置", "", error, config_page());
            }

            if (!allow_sensitive_changes_) {
                std::string before;
                try {
                    before = read_file(*file);
                } catch (const std::exception&) {
                    // No readable current file: treat every sensitive key as new.
                }
                if (const auto key = sensitive_change(before, content); key.has_value()) {
                    audit("admin.config.denied", "denied", *key);
                    return page(version, "编辑配置", "",
                                "该文件会改动敏感键 " + *key +
                                    "（路径、监听地址或凭据）。如需允许，请先在配置中设置 "
                                    "server.admin_allow_sensitive_changes = true 并重启。",
                                edit_page(*file, content));
                }
            }

            const Validation validation = validate_content(main_path, sites_dir, *file, content);
            if (!validation.ok) {
                return page(version, "编辑配置", "", join(validation.messages, "；"),
                            edit_page(*file, content));
            }
            if (path == "/config/validate") {
                return page(version, "编辑配置", "校验通过，尚未写入。", "",
                            edit_page(*file, content));
            }

            // Keep the last good file. A failed reload then puts the old
            // content back, so a restart never picks up a config the running
            // process rejected.
            const fs::path backup = file->string() + ".bak";
            std::error_code copy_code;
            fs::copy_file(*file, backup, fs::copy_options::overwrite_existing, copy_code);
            if (copy_code) {
                return page(version, "编辑配置", "",
                            "无法备份当前文件: " + copy_code.message(), edit_page(*file, content));
            }

            const bool written = write_config_file(*file, content, &error);
            if (!written) {
                audit("admin.config.save", "failure", file->string());
                return page(version, "编辑配置", "", error, edit_page(*file, content));
            }

            std::string reload_error;
            if (!manager_.reload(&reload_error)) {
                // Restore the previous bytes and reload them so the running
                // service and the file on disk stay in sync.
                std::error_code restore_code;
                fs::copy_file(backup, *file, fs::copy_options::overwrite_existing, restore_code);
                std::string ignored;
                (void)manager_.reload(&ignored);
                audit("admin.config.save", "failure",
                      file->string() + ": " + reload_error +
                          (restore_code ? " (restore failed)" : " (restored)"));
                return page(version, "编辑配置",
                            "重新加载失败，已恢复为保存前的内容。" +
                                std::string(restore_code ? "（但恢复文件失败，请手工检查）" : ""),
                            reload_error, edit_page(*file, read_file(*file)));
            }
            audit("admin.config.save", "success", file->string());
            return redirect_with_message("/config/edit?file=" + url_encode(file->string()),
                                         "已保存并重新加载。", "", version);
        }
        return error_page(version, http::status::not_found, "not found");
    } catch (const std::exception& failure) {
        return error_page(version, http::status::internal_server_error, failure.what());
    }
}

http::response<http::string_body> Server::Impl::confirm_page(unsigned version,
                                                             const std::string& action,
                                                             const Form& fields,
                                                             const std::string& prompt) {
    std::string body = "<h2>请确认</h2><p>" + escape(prompt) + "</p>";
    body += "<form method=\"post\" action=\"" + escape(action) + "\">";
    for (const auto& [name, value] : fields) {
        body += "<input type=\"hidden\" name=\"" + escape(name) + "\" value=\"" + escape(value) +
                "\">";
    }
    body += "<button class=\"primary\" type=\"submit\">确认</button>";
    body += "<a href=\"/\" style=\"margin-left:8px\">取消</a></form>";
    return page(version, "请确认", "", "", body);
}

Server::Server(runtime::Manager& manager, std::string listen, std::string token,
               bool allow_sensitive_changes)
    : impl_(std::make_unique<Impl>(manager, std::move(listen), std::move(token),
                                   allow_sensitive_changes)) {}

Server::~Server() = default;

void Server::run() { impl_->run(); }

void Server::stop() { impl_->stop(); }

const std::string& Server::bound() const { return impl_->bound(); }

}  // namespace sha::admin
