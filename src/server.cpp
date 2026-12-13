// SPDX-License-Identifier: GPL-3.0-or-later
#include "server.hpp"

#include "crypto.hpp"
#include "time_util.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <boost/asio.hpp>
#include <boost/asio/local/stream_protocol.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace sha::server {

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;
using unix_socket = net::local::stream_protocol;

namespace {

constexpr std::uint64_t kBodyLimit = 64 * 1024;

std::string html_escape(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (const char c : value) {
        switch (c) {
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
                out.push_back(c);
        }
    }
    return out;
}

std::string url_decode(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '+') {
            out.push_back(' ');
            continue;
        }
        if (value[i] == '%' && i + 2 < value.size()) {
            const auto hex = [](char c) -> int {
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
            const int high = hex(value[i + 1]);
            const int low = hex(value[i + 2]);
            if (high >= 0 && low >= 0) {
                out.push_back(static_cast<char>(high * 16 + low));
                i += 2;
                continue;
            }
        }
        out.push_back(value[i]);
    }
    return out;
}

std::string trim(std::string_view value) {
    std::size_t begin = 0;
    std::size_t end = value.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(value[begin]))) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(value[end - 1]))) {
        --end;
    }
    return std::string(value.substr(begin, end - begin));
}

using Form = std::vector<std::pair<std::string, std::string>>;

Form parse_form(std::string_view body) {
    Form fields;
    std::size_t start = 0;
    while (start <= body.size()) {
        const std::size_t ampersand = body.find('&', start);
        const std::size_t end = ampersand == std::string_view::npos ? body.size() : ampersand;
        const std::string_view pair = body.substr(start, end - start);
        const std::size_t equals = pair.find('=');
        std::string name;
        std::string value;
        if (equals == std::string_view::npos) {
            name = url_decode(pair);
        } else {
            name = url_decode(pair.substr(0, equals));
            value = url_decode(pair.substr(equals + 1));
        }
        if (!name.empty()) {
            fields.emplace_back(std::move(name), std::move(value));
        }
        if (ampersand == std::string_view::npos) {
            break;
        }
        start = ampersand + 1;
    }
    return fields;
}

std::optional<std::string> form_field(const Form& form, std::string_view name) {
    for (const auto& [key, value] : form) {
        if (key == name) {
            return value;
        }
    }
    return std::nullopt;
}

std::optional<std::string> cookie_value(std::string_view header, std::string_view name) {
    std::size_t start = 0;
    while (start < header.size()) {
        const std::size_t semicolon = header.find(';', start);
        const std::size_t end = semicolon == std::string_view::npos ? header.size() : semicolon;
        const std::string_view pair = header.substr(start, end - start);
        const std::size_t equals = pair.find('=');
        if (equals != std::string_view::npos) {
            if (trim(pair.substr(0, equals)) == name) {
                return std::string(pair.substr(equals + 1));
            }
        }
        if (semicolon == std::string_view::npos) {
            break;
        }
        start = semicolon + 1;
    }
    return std::nullopt;
}

// `rd` must be a local path so the login form cannot bounce to other origins.
std::string safe_redirect(std::string_view rd) {
    if (rd.size() >= 1 && rd.front() == '/' && !(rd.size() >= 2 && rd[1] == '/') &&
        !(rd.size() >= 2 && rd[1] == '\\')) {
        return std::string(rd);
    }
    return "/";
}

http::response<http::string_body> make_response(http::status status, unsigned int version,
                                                 std::string body,
                                                 std::string_view content_type) {
    http::response<http::string_body> response{status, version};
    response.set(http::field::content_type, content_type);
    response.set(http::field::server, "smart-http-auth");
    response.set("X-Content-Type-Options", "nosniff");
    response.body() = std::move(body);
    response.prepare_payload();
    return response;
}

http::response<http::string_body> redirect_response(std::string location, unsigned int version) {
    http::response<http::string_body> response{http::status::found, version};
    response.set(http::field::location, std::move(location));
    response.set(http::field::server, "smart-http-auth");
    response.body() = "redirecting";
    response.prepare_payload();
    return response;
}

std::string cookie_header(std::string_view name, std::string_view value, std::string_view path,
                          std::optional<std::int64_t> max_age, bool secure, bool http_only) {
    std::string cookie(name);
    cookie += '=';
    cookie += value;
    cookie += "; Path=";
    cookie += path;
    if (max_age.has_value()) {
        cookie += "; Max-Age=";
        cookie += std::to_string(*max_age);
    }
    if (http_only) {
        cookie += "; HttpOnly";
    }
    cookie += "; SameSite=Lax";
    if (secure) {
        cookie += "; Secure";
    }
    return cookie;
}

bool request_is_secure(const http::request<http::string_body>& request) {
    return request["X-Forwarded-Proto"] == "https";
}

std::string login_page(const std::string& site_id, const std::string& rd, const std::string& csrf,
                       const std::string& error, bool remember_allowed) {
    std::string html;
    html += "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">";
    html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
    html += "<title>登录 - " + html_escape(site_id) + "</title><style>";
    html += "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f6f7f9;"
            "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}"
            "form{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 4px 24px "
            "rgba(0,0,0,.08);width:min(92vw,22rem)}h1{font-size:1.25rem;margin:0 0 1.25rem}"
            "label{display:block;font-size:.85rem;color:#444;margin:.75rem 0 .25rem}"
            "input[type=text],input[type=password]{width:100%;padding:.6rem;border:1px solid "
            "#ccd;border-radius:6px;box-sizing:border-box;font-size:1rem}"
            "button{margin-top:1.25rem;width:100%;padding:.65rem;border:0;border-radius:6px;"
            "background:#14181d;color:#fff;font-size:1rem;cursor:pointer}"
            ".error{background:#fdecec;color:#a11;padding:.6rem;border-radius:6px;font-size:.85rem;"
            "margin-bottom:.5rem}.remember{display:flex;align-items:center;gap:.4rem;"
            "font-size:.85rem;color:#444;margin-top:.9rem}";
    html += "</style></head><body><form method=\"post\" action=\"/auth/login\">";
    html += "<h1>" + html_escape(site_id) + "</h1>";
    if (!error.empty()) {
        html += "<div class=\"error\">" + html_escape(error) + "</div>";
    }
    html += "<input type=\"hidden\" name=\"rd\" value=\"" + html_escape(rd) + "\">";
    html += "<input type=\"hidden\" name=\"csrf\" value=\"" + html_escape(csrf) + "\">";
    html += "<label for=\"username\">用户名</label>";
    html += "<input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" "
            "required autofocus>";
    html += "<label for=\"password\">密码</label>";
    html += "<input id=\"password\" name=\"password\" type=\"password\" "
            "autocomplete=\"current-password\" required>";
    if (remember_allowed) {
        html += "<label class=\"remember\"><input type=\"checkbox\" name=\"remember\" "
                "value=\"1\">记住我（30 天）</label>";
    }
    html += "<button type=\"submit\">登录</button></form></body></html>";
    return html;
}

std::string display_site_id(const config::Site& site) { return site.id; }

struct RequestInfo {
    std::string path;
    std::string query;
    std::string peer;
};

template <typename Socket>
std::string socket_peer(const Socket& socket) {
    if constexpr (std::is_same_v<Socket, tcp::socket>) {
        beast::error_code error;
        const auto endpoint = socket.remote_endpoint(error);
        if (!error) {
            return endpoint.address().to_string();
        }
    }
    (void)socket;
    return "unix";
}

template <typename Socket>
class HttpSession : public std::enable_shared_from_this<HttpSession<Socket>> {
   public:
    HttpSession(Socket socket, auth::Service& service, std::string default_site)
        : socket_(std::move(socket)),
          service_(service),
          default_site_(std::move(default_site)) {}

    void start() { do_read(); }

   private:
    void do_read() {
        parser_.emplace();
        parser_->body_limit(kBodyLimit);
        http::async_read(socket_, buffer_, *parser_,
                         [self = this->shared_from_this()](beast::error_code error,
                                                           std::size_t bytes) {
                             self->on_read(error, bytes);
                         });
    }

    void on_read(beast::error_code error, std::size_t /*bytes*/) {
        if (error == http::error::end_of_stream) {
            close();
            return;
        }
        if (error) {
            close();
            return;
        }

        request_ = parser_->release();
        try {
            response_ = handle(request_);
        } catch (const std::exception&) {
            // A bug or a database failure must not take the whole service down.
            response_ = make_response(http::status::internal_server_error, request_.version(),
                                      "internal error", "text/plain; charset=utf-8");
        }
        response_.keep_alive(request_.keep_alive());
        response_.prepare_payload();

        http::async_write(socket_, response_,
                          [self = this->shared_from_this()](beast::error_code write_error,
                                                            std::size_t) {
                              self->on_write(write_error);
                          });
    }

    void on_write(beast::error_code error) {
        if (error) {
            close();
            return;
        }
        if (!response_.keep_alive()) {
            close();
            return;
        }
        buffer_.consume(buffer_.size());
        do_read();
    }

    void close() {
        beast::error_code error;
        socket_.shutdown(Socket::shutdown_both, error);
        socket_.close(error);
    }

    http::response<http::string_body> handle(const http::request<http::string_body>& request) {
        RequestInfo info;
        const std::string target(request.target());
        const std::size_t question = target.find('?');
        info.path = target.substr(0, question == std::string::npos ? target.size() : question);
        info.query = question == std::string::npos ? "" : target.substr(question + 1);
        info.peer = socket_peer(socket_);

        auth::RequestContext context;
        context.ip = client_ip(request, info.peer);
        context.user_agent = std::string(request[http::field::user_agent]);
        context.remember = false;

        const config::Site* site = resolve_site(request);
        const unsigned version = request.version();

        if (info.path == "/auth/health") {
            return make_response(http::status::ok, version, "ok", "text/plain; charset=utf-8");
        }
        if (info.path == "/auth/login") {
            if (site == nullptr || site->mode == config::SiteMode::Basic) {
                return make_response(http::status::not_found, version, "unknown site",
                                     "text/plain; charset=utf-8");
            }
            if (site->mode == config::SiteMode::ExternalOAuth) {
                return make_response(http::status::not_implemented, version,
                                     "external oauth is not implemented yet",
                                     "text/plain; charset=utf-8");
            }
            if (request.method() == http::verb::get) {
                return show_login(*site, info.query, context, version, request);
            }
            if (request.method() == http::verb::post) {
                return submit_login(*site, request, info.query, context, version);
            }
            return make_response(http::status::method_not_allowed, version, "method not allowed",
                                 "text/plain; charset=utf-8");
        }
        if (info.path == "/auth/logout") {
            return logout(site, request, info.query, version);
        }
        if (info.path == "/_auth" || info.path == "/auth/check") {
            if (site == nullptr) {
                return make_response(http::status::not_found, version, "unknown site",
                                     "text/plain; charset=utf-8");
            }
            return check(*site, request, context, version);
        }

        return make_response(http::status::not_found, version, "not found",
                             "text/plain; charset=utf-8");
    }

    const config::Site* resolve_site(const http::request<http::string_body>& request) {
        const std::string explicit_site = std::string(request["X-Auth-Site"]);
        if (!explicit_site.empty()) {
            for (const config::Site& site : service_.config().sites) {
                if (site.id == explicit_site) {
                    return &site;
                }
            }
            return nullptr;
        }

        // A dedicated socket unambiguously identifies one site, regardless of
        // the Host header nginx forwards for a unix socket.
        if (!default_site_.empty()) {
            for (const config::Site& site : service_.config().sites) {
                if (site.id == default_site_) {
                    return &site;
                }
            }
            return nullptr;
        }

        const std::string host = std::string(request[http::field::host]);
        if (!host.empty()) {
            return service_.site_for_host(host);
        }
        return nullptr;
    }

    static std::string client_ip(const http::request<http::string_body>& request,
                                 std::string_view fallback) {
        const std::string forwarded = std::string(request["X-Forwarded-For"]);
        if (!forwarded.empty()) {
            const std::size_t comma = forwarded.find(',');
            const std::string first =
                trim(std::string_view(forwarded).substr(0, comma == std::string::npos
                                                              ? forwarded.size()
                                                              : comma));
            if (!first.empty()) {
                return first;
            }
        }
        return std::string(fallback);
    }

    std::string session_cookie(const config::Site& site,
                               const http::request<http::string_body>& request) const {
        const auto header = request[http::field::cookie];
        if (header.empty()) {
            return {};
        }
        const auto value = cookie_value(std::string_view(header.data(), header.size()),
                                        service_.cookie_name(site));
        return value.value_or(std::string{});
    }

    http::response<http::string_body> show_login(const config::Site& site, std::string_view query,
                                                 const auth::RequestContext& context,
                                                 unsigned version,
                                                 const http::request<http::string_body>& request) {
        const std::string rd = safe_redirect(form_or_query(query, "rd").value_or("/"));

        const std::string existing = session_cookie(site, request);
        if (!existing.empty()) {
            const auto now = now_ms();
            const auto result = service_.authorize(site, existing, rd, context, now);
            if (result.status == auth::AuthzStatus::Allow) {
                return redirect_response(rd, version);
            }
        }

        const std::string csrf = crypto::random_token(16);
        const bool secure = request_is_secure(request);
        auto response = make_response(http::status::ok, version,
                                      login_page(display_site_id(site), rd, csrf, "",
                                                 site.mode != config::SiteMode::Basic),
                                      "text/html; charset=utf-8");
        response.set(http::field::set_cookie,
                     cookie_header("sha_csrf", csrf, "/", std::nullopt, secure, true));
        response.set("Content-Security-Policy",
                     "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
        response.set("X-Frame-Options", "DENY");
        response.set("Referrer-Policy", "no-referrer");
        return response;
    }

    http::response<http::string_body> submit_login(const config::Site& site,
                                                   const http::request<http::string_body>& request,
                                                   std::string_view /*query*/,
                                                   const auth::RequestContext& base_context,
                                                   unsigned version) {
        const Form form = parse_form(request.body());
        const std::string rd = safe_redirect(form_field(form, "rd").value_or("/"));
        const std::string csrf_cookie =
            cookie_value(std::string_view(request[http::field::cookie].data(),
                                          request[http::field::cookie].size()),
                         "sha_csrf")
                .value_or(std::string{});
        const std::string csrf_field = form_field(form, "csrf").value_or(std::string{});
        if (csrf_cookie.empty() || !crypto::constant_time_equal(csrf_cookie, csrf_field)) {
            return make_response(http::status::forbidden, version, "csrf validation failed",
                                 "text/plain; charset=utf-8");
        }

        auth::RequestContext context = base_context;
        context.remember = form_field(form, "remember").has_value();
        const std::string username = form_field(form, "username").value_or(std::string{});
        const std::string password = form_field(form, "password").value_or(std::string{});

        const auto result =
            service_.login_password(site, username, password, context, now_ms());

        const bool secure = request_is_secure(request);
        switch (result.status) {
            case auth::LoginStatus::Ok: {
                std::optional<std::int64_t> lifetime;
                if (context.remember) {
                    lifetime = static_cast<std::int64_t>(
                        std::chrono::duration_cast<std::chrono::seconds>(
                            service_.config().session.remember)
                            .count());
                }
                auto response = redirect_response(rd, version);
                response.insert(http::field::set_cookie,
                                cookie_header(service_.cookie_name(site), result.session_id, "/",
                                              lifetime, secure, true));
                response.insert(http::field::set_cookie,
                                cookie_header("sha_csrf", "", "/", 0, secure, true));
                return response;
            }
            case auth::LoginStatus::RateLimited:
                return make_response(http::status::too_many_requests, version,
                                     login_page(display_site_id(site), rd, csrf_cookie,
                                                "尝试次数过多，请稍后再试",
                                                site.mode != config::SiteMode::Basic),
                                     "text/html; charset=utf-8");
            case auth::LoginStatus::Disabled:
                return make_response(http::status::forbidden, version,
                                     login_page(display_site_id(site), rd, csrf_cookie,
                                                "账号已被禁用",
                                                site.mode != config::SiteMode::Basic),
                                     "text/html; charset=utf-8");
            case auth::LoginStatus::InvalidCredentials:
            case auth::LoginStatus::Internal:
                return make_response(http::status::unauthorized, version,
                                     login_page(display_site_id(site), rd, csrf_cookie,
                                                "用户名或密码错误",
                                                site.mode != config::SiteMode::Basic),
                                     "text/html; charset=utf-8");
        }
        return make_response(http::status::internal_server_error, version, "internal error",
                             "text/plain; charset=utf-8");
    }

    http::response<http::string_body> check(const config::Site& site,
                                            const http::request<http::string_body>& request,
                                            const auth::RequestContext& context,
                                            unsigned version) {
        const std::string original =
            std::string(request["X-Original-URI"]).empty()
                ? std::string(request.target())
                : std::string(request["X-Original-URI"]);

        const std::string cookie = session_cookie(site, request);
        if (!cookie.empty()) {
            const auto result = service_.authorize(site, cookie, original, context, now_ms());
            switch (result.status) {
                case auth::AuthzStatus::Allow: {
                    auto response = make_response(http::status::ok, version, "", "text/plain");
                    for (const auto& [name, value] :
                         service_.identity_headers(site, result.user, result.session.score)) {
                        response.set(name, value);
                    }
                    return response;
                }
                case auth::AuthzStatus::Forbidden:
                    return make_response(http::status::forbidden, version, "forbidden",
                                         "text/plain; charset=utf-8");
                case auth::AuthzStatus::BadRequest:
                    return make_response(http::status::bad_request, version, "bad request",
                                         "text/plain; charset=utf-8");
                case auth::AuthzStatus::RateLimited:
                case auth::AuthzStatus::LoginRequired:
                    break;
            }
        }

        if (site.mode == config::SiteMode::Basic) {
            const std::string header = std::string(request[http::field::authorization]);
            if (header.rfind("Basic ", 0) == 0 || header.rfind("basic ", 0) == 0) {
                std::string decoded;
                try {
                    decoded = crypto::base64url_decode(replace_standard_base64(header.substr(6)));
                } catch (const std::exception&) {
                    decoded.clear();
                }
                const std::size_t colon = decoded.find(':');
                if (colon != std::string::npos) {
                    const auto result =
                        service_.authorize_basic(site, decoded.substr(0, colon),
                                                 decoded.substr(colon + 1), original, context,
                                                 now_ms());
                    switch (result.status) {
                        case auth::AuthzStatus::Allow: {
                            auto response =
                                make_response(http::status::ok, version, "", "text/plain");
                            for (const auto& [name, value] : service_.identity_headers(
                                     site, result.user, 0)) {
                                response.set(name, value);
                            }
                            return response;
                        }
                        case auth::AuthzStatus::Forbidden:
                            return make_response(http::status::forbidden, version, "forbidden",
                                                 "text/plain; charset=utf-8");
                        case auth::AuthzStatus::RateLimited:
                            return make_response(http::status::too_many_requests, version,
                                                 "too many requests",
                                                 "text/plain; charset=utf-8");
                        case auth::AuthzStatus::BadRequest:
                            return make_response(http::status::bad_request, version, "bad request",
                                                 "text/plain; charset=utf-8");
                        case auth::AuthzStatus::LoginRequired:
                            break;
                    }
                }
            }
            auto response = make_response(http::status::unauthorized, version, "unauthorized",
                                          "text/plain; charset=utf-8");
            response.set(http::field::www_authenticate,
                         "Basic realm=\"" + site.id + "\", charset=\"UTF-8\"");
            return response;
        }

        auto response = make_response(http::status::unauthorized, version, "unauthorized",
                                      "text/plain; charset=utf-8");
        return response;
    }

    http::response<http::string_body> logout(const config::Site* site,
                                             const http::request<http::string_body>& request,
                                             std::string_view query, unsigned version) {
        std::string rd = safe_redirect(form_or_query(query, "rd").value_or("/"));
        if (site != nullptr) {
            const std::string cookie = session_cookie(*site, request);
            if (!cookie.empty()) {
                service_.logout(cookie);
            }
            const bool secure = request_is_secure(request);
            auto response = redirect_response(rd, version);
            response.set(http::field::set_cookie,
                         cookie_header(service_.cookie_name(*site), "", "/", 0, secure, true));
            return response;
        }
        return redirect_response(rd, version);
    }

    static std::optional<std::string> form_or_query(std::string_view query,
                                                    std::string_view name) {
        for (const auto& [key, value] : parse_form(query)) {
            if (key == name) {
                return value;
            }
        }
        return std::nullopt;
    }

    // Accept standard base64 (with + / =) for Authorization headers.
    static std::string replace_standard_base64(std::string value) {
        for (char& c : value) {
            if (c == '+') {
                c = '-';
            } else if (c == '/') {
                c = '_';
            }
        }
        while (!value.empty() && value.back() == '=') {
            value.pop_back();
        }
        return value;
    }

    Socket socket_;
    auth::Service& service_;
    std::string default_site_;
    beast::flat_buffer buffer_;
    std::optional<http::request_parser<http::string_body>> parser_;
    http::request<http::string_body> request_;
    http::response<http::string_body> response_;
};

}  // namespace

std::string site_listen(const config::Config& config, const config::Site& site) {
    return site.listen.value_or(config.server.listen);
}

class Server::Impl {
   public:
    explicit Impl(auth::Service& service) : service_(service) { bind_listeners(); }

    void run() { ioc_.run(); }

    const std::vector<std::string>& bound() const { return bound_; }

    void stop() {
        for (const auto& listener : listeners_) {
            if (listener->unix_acceptor) {
                listener->unix_acceptor->close();
            }
            if (listener->tcp_acceptor) {
                listener->tcp_acceptor->close();
            }
        }
        ioc_.stop();
    }

   private:
    struct Listener {
        std::string listen;
        std::string site;  // empty when several sites share the socket
        std::unique_ptr<unix_socket::acceptor> unix_acceptor;
        std::unique_ptr<tcp::acceptor> tcp_acceptor;
    };

    void bind_listeners() {
        // The global listener always exists; per-site listeners add their own
        // sockets. A listen string used by exactly one site identifies that
        // site; otherwise requests resolve by the Host header.
        std::map<std::string, std::vector<std::string>> sites_for_listen;
        sites_for_listen[service_.config().server.listen];

        for (const config::Site& site : service_.config().sites) {
            sites_for_listen[site_listen(service_.config(), site)].push_back(site.id);
        }

        for (const auto& [listen, sites] : sites_for_listen) {
            auto listener = std::make_shared<Listener>();
            listener->listen = listen;
            // Only a socket that a site explicitly asked for identifies that
            // site on its own; the shared global socket always uses the Host
            // header or X-Auth-Site.
            const bool dedicated = listen != service_.config().server.listen;
            listener->site = dedicated && sites.size() == 1 ? sites.front() : std::string();
            if (listen.rfind("unix:", 0) == 0) {
                bind_unix(*listener, listen.substr(5));
            } else if (listen.rfind("tcp:", 0) == 0) {
                bind_tcp(*listener, listen.substr(4));
            } else {
                throw std::runtime_error("unsupported listen address: " + listen);
            }
            bound_.push_back(describe(*listener));
            listeners_.push_back(std::move(listener));
        }

        for (const auto& listener : listeners_) {
            if (listener->unix_acceptor) {
                accept_unix(listener);
            } else {
                accept_tcp(listener);
            }
        }
    }

    static std::string describe(Listener& listener) {
        if (listener.unix_acceptor) {
            return "unix:" + listener.unix_acceptor->local_endpoint().path();
        }
        const tcp::endpoint endpoint = listener.tcp_acceptor->local_endpoint();
        return "tcp:" + endpoint.address().to_string() + ":" +
               std::to_string(endpoint.port());
    }

    void bind_unix(Listener& listener, const std::string& path) {
        std::error_code error;
        const std::filesystem::path socket_path(path);
        if (socket_path.has_parent_path()) {
            std::filesystem::create_directories(socket_path.parent_path(), error);
        }
        std::filesystem::remove(socket_path, error);

        unix_socket::endpoint endpoint(path);
        listener.unix_acceptor = std::make_unique<unix_socket::acceptor>(ioc_);
        listener.unix_acceptor->open(endpoint.protocol());
        listener.unix_acceptor->bind(endpoint);
        listener.unix_acceptor->listen(net::socket_base::max_listen_connections);
        ::chmod(path.c_str(), 0660);
    }

    void bind_tcp(Listener& listener, const std::string& address) {
        const std::size_t colon = address.rfind(':');
        if (colon == std::string::npos) {
            throw std::runtime_error("tcp listen must be tcp:host:port");
        }
        const std::string host = address.substr(0, colon);
        const unsigned short port =
            static_cast<unsigned short>(std::stoul(address.substr(colon + 1)));
        tcp::endpoint endpoint(net::ip::make_address(host), port);
        listener.tcp_acceptor = std::make_unique<tcp::acceptor>(ioc_);
        listener.tcp_acceptor->open(endpoint.protocol());
        listener.tcp_acceptor->set_option(net::socket_base::reuse_address(true));
        listener.tcp_acceptor->bind(endpoint);
        listener.tcp_acceptor->listen(net::socket_base::max_listen_connections);
    }

    void accept_unix(const std::shared_ptr<Listener>& listener) {
        listener->unix_acceptor->async_accept(
            [this, listener](beast::error_code error, unix_socket::socket socket) {
                if (!error) {
                    std::make_shared<HttpSession<unix_socket::socket>>(
                        std::move(socket), service_, listener->site)
                        ->start();
                }
                if (listener->unix_acceptor->is_open()) {
                    accept_unix(listener);
                }
            });
    }

    void accept_tcp(const std::shared_ptr<Listener>& listener) {
        listener->tcp_acceptor->async_accept(
            [this, listener](beast::error_code error, tcp::socket socket) {
                if (!error) {
                    std::make_shared<HttpSession<tcp::socket>>(std::move(socket), service_,
                                                                listener->site)
                        ->start();
                }
                if (listener->tcp_acceptor->is_open()) {
                    accept_tcp(listener);
                }
            });
    }

    auth::Service& service_;
    net::io_context ioc_{1};
    std::vector<std::shared_ptr<Listener>> listeners_;
    std::vector<std::string> bound_;
};

Server::Server(auth::Service& service) : service_(service) {
    impl_ = std::make_unique<Impl>(service_);
}

Server::~Server() = default;

void Server::run() { impl_->run(); }
void Server::stop() { impl_->stop(); }

const std::vector<std::string>& Server::bound() const { return impl_->bound(); }

}  // namespace sha::server
