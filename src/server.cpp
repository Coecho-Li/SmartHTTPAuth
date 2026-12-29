// SPDX-License-Identifier: GPL-3.0-or-later
#include "server.hpp"

#include "crypto.hpp"
#include "i18n.hpp"
#include "log.hpp"
#include "metrics.hpp"
#include "time_util.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <boost/asio.hpp>
#include <boost/asio/local/stream_protocol.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <ctime>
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

// Shows enough of the address to recognise it without printing the whole
// mailbox on a shared screen: a***@example.com.
std::string mask_email(std::string_view email) {
    const std::size_t at = email.find('@');
    if (at == std::string_view::npos || at == 0) {
        return {};
    }
    std::string out(1, email.front());
    out += "***";
    out.append(email.substr(at));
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
// Only printable, non-control ASCII is accepted: a CR/LF or TAB here would let
// a caller inject response headers (or, for browsers that strip TAB, turn
// "/\t/evil" into a protocol-relative URL).
std::string safe_redirect(std::string_view rd) {
    constexpr std::size_t kMaxRedirect = 2048;
    if (rd.empty() || rd.size() > kMaxRedirect) {
        return "/";
    }
    if (rd.front() != '/') {
        return "/";
    }
    if (rd.size() >= 2 && (rd[1] == '/' || rd[1] == '\\')) {
        return "/";
    }
    std::size_t depth = 0;
    std::size_t start = 1;
    for (std::size_t i = 0; i <= rd.size(); ++i) {
        const bool end = i == rd.size() || rd[i] == '/';
        if (!end) {
            const char c = rd[i];
            if (c < 0x21 || c == 0x7f || c == '\\') {
                return "/";
            }
            continue;
        }
        const std::string_view segment = rd.substr(start, i - start);
        if (segment == "..") {
            if (depth == 0) {
                return "/";
            }
            --depth;
        } else if (!segment.empty() && segment != ".") {
            ++depth;
        }
        start = i + 1;
    }
    return std::string(rd);
}

// A Location value is written verbatim by the serializer, so refuse anything
// that could terminate the header block.
bool header_value_is_safe(std::string_view value) {
    if (value.size() > 4096) {
        return false;
    }
    for (const char c : value) {
        if (c < 0x21 || c == 0x7f) {
            return false;
        }
    }
    return true;
}

// X-Original-URI comes from the proxy and is used for policy matching. Accept
// only a bounded absolute path: a bare "//host" or a control character would
// otherwise reach the normalizer / logs.
bool valid_original_uri(std::string_view uri) {
    if (uri.empty() || uri.size() > 8192 || uri.front() != '/') {
        return false;
    }
    if (uri.size() >= 2 && uri[1] == '/') {
        return false;
    }
    for (const char c : uri) {
        if (c < 0x20 || c == 0x7f) {
            return false;
        }
    }
    return true;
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
    if (!header_value_is_safe(location)) {
        location = "/";
    }
    http::response<http::string_body> response{http::status::found, version};
    response.set(http::field::location, std::move(location));
    response.set(http::field::server, "smart-http-auth");
    response.body() = "redirecting";
    response.prepare_payload();
    return response;
}

// 303 keeps the browser on a GET after a POST, so reloading the result page
// cannot repeat a state change.
http::response<http::string_body> see_other(std::string location, unsigned int version) {
    auto response = redirect_response(std::move(location), version);
    response.result(http::status::see_other);
    return response;
}

std::string cookie_header(std::string_view name, std::string_view value, std::string_view path,
                          std::optional<std::int64_t> max_age, bool secure, bool http_only,
                          std::string_view domain = {}) {
    std::string cookie(name);
    cookie += '=';
    cookie += value;
    cookie += "; Path=";
    cookie += path;
    if (max_age.has_value()) {
        cookie += "; Max-Age=";
        cookie += std::to_string(*max_age);
    }
    if (!domain.empty()) {
        cookie += "; Domain=";
        cookie += domain;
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

bool forwarded_proto_is_https(const http::request<http::string_body>& request) {
    std::string proto = std::string(request["X-Forwarded-Proto"]);
    const std::size_t comma = proto.find(',');
    if (comma != std::string::npos) {
        proto.resize(comma);
    }
    const std::size_t first = proto.find_first_not_of(" \t");
    const std::size_t last = proto.find_last_not_of(" \t");
    if (first == std::string::npos) {
        return false;
    }
    proto = proto.substr(first, last - first + 1);
    for (char& c : proto) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return proto == "https";
}

std::string first_header_value(std::string_view value) {
    std::string text(value);
    const std::size_t comma = text.find(',');
    if (comma != std::string::npos) {
        text.resize(comma);
    }
    const std::size_t first = text.find_first_not_of(" \t");
    const std::size_t last = text.find_last_not_of(" \t");
    if (first == std::string::npos) {
        return {};
    }
    return text.substr(first, last - first + 1);
}

struct UrlParts {
    std::string scheme;
    std::string host;
};

UrlParts parse_url(std::string_view url) {
    UrlParts parts;
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) {
        return parts;
    }
    parts.scheme.assign(url.substr(0, scheme_end));
    std::string_view rest = url.substr(scheme_end + 3);
    const std::size_t slash = rest.find('/');
    if (slash != std::string_view::npos) {
        rest = rest.substr(0, slash);
    }
    parts.host.assign(rest);
    for (char& c : parts.scheme) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return parts;
}

// Host the browser sees. Only the Host header is trusted: nginx derives it from
// $host, while X-Forwarded-Host is passed through from the client by default,
// which would let a caller pick the WebAuthn origin.
std::string request_host(const http::request<http::string_body>& request,
                         std::string_view public_url) {
    std::string host = first_header_value(request[http::field::host]);
    if (host.empty()) {
        host = parse_url(public_url).host;
    }
    return host;
}

std::string request_origin(const http::request<http::string_body>& request,
                           std::string_view public_url) {
    std::string scheme = first_header_value(request["X-Forwarded-Proto"]);
    for (char& c : scheme) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    std::string host = request_host(request, public_url);
    if (scheme != "http" && scheme != "https") {
        const UrlParts parts = parse_url(public_url);
        scheme = parts.scheme == "https" ? "https" : "http";
    }
    if (scheme == "https" && host.size() > 4 && host.rfind(":443") == host.size() - 4) {
        host.resize(host.size() - 4);
    } else if (scheme == "http" && host.size() > 3 &&
               host.rfind(":80") == host.size() - 3) {
        host.resize(host.size() - 3);
    }
    return scheme + "://" + host;
}

std::string request_rp_id(const http::request<http::string_body>& request,
                          std::string_view public_url) {
    return auth::normalize_host(request_host(request, public_url));
}

std::string js_quote(std::string_view value) {
    std::string out = "'";
    for (const unsigned char c : value) {
        switch (c) {
            case '\\':
                out += "\\\\";
                break;
            case '\'':
                out += "\\'";
                break;
            case '"':
                out += "\\\"";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '<':
                out += "\\x3c";
                break;
            case '>':
                out += "\\x3e";
                break;
            case '&':
                out += "\\x26";
                break;
            default:
                out.push_back(static_cast<char>(c));
                break;
        }
    }
    out += "'";
    return out;
}

std::string webauthn_script(bool create, std::string_view nonce) {
    std::string html = "<script nonce=\"" + html_escape(nonce) + "\">";
    html += "(function(){"
            "var input=document.getElementById('webauthn-options');"
            "var status=document.getElementById('webauthn-status');"
            "if(!window.PublicKeyCredential){status.textContent=" +
            js_quote(i18n::tr("login.webauthn.unsupported")) +
            ";return;}"
            "var options=JSON.parse(input.value);"
            "function b64(buffer){var bytes=new Uint8Array(buffer);var s='';"
            "for(var i=0;i<bytes.length;i++){s+=String.fromCharCode(bytes[i]);}"
            "return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}"
            "function finish(payload){"
            "document.getElementById('webauthn-credential').value=JSON.stringify(payload);"
            "document.getElementById('webauthn-finish').submit();}"
            "function failed(err){status.textContent=" +
            js_quote(i18n::tr("login.webauthn.failed")) +
            "+(err&&err.message?err.message:String(err));}";
    if (create) {
        html += "navigator.credentials.create({publicKey:options.publicKey}).then(function(cred){"
                "finish({id:cred.id,rawId:b64(cred.rawId),type:cred.type,response:{"
                "clientDataJSON:b64(cred.response.clientDataJSON),"
                "attestationObject:b64(cred.response.attestationObject),"
                "transports:(cred.response.getTransports?cred.response.getTransports():[])"
                "}});}).catch(failed);";
    } else {
        html += "navigator.credentials.get({publicKey:options.publicKey}).then(function(cred){"
                "finish({id:cred.id,rawId:b64(cred.rawId),type:cred.type,response:{"
                "clientDataJSON:b64(cred.response.clientDataJSON),"
                "authenticatorData:b64(cred.response.authenticatorData),"
                "signature:b64(cred.response.signature),"
                "userHandle:cred.response.userHandle?b64(cred.response.userHandle):null"
                "}});}).catch(failed);";
    }
    html += "})();</script>";
    return html;
}

std::string login_page(const std::string& site_id, const std::string& rd, const std::string& csrf,
                       const std::string& error, bool remember_allowed,
                       bool reset_available = false) {
    std::string html;
    html += "<!DOCTYPE html><html lang=\"" + html_escape(i18n::language_code()) +
            "\"><head><meta charset=\"utf-8\">";
    html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
    html += "<title>" + html_escape(i18n::trf("login.title", site_id)) + "</title><style>";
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
    html += "<label for=\"username\">" + html_escape(i18n::tr("login.username")) + "</label>";
    html += "<input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" "
            "required autofocus>";
    html += "<label for=\"password\">" + html_escape(i18n::tr("login.password")) + "</label>";
    html += "<input id=\"password\" name=\"password\" type=\"password\" "
            "autocomplete=\"current-password\" required>";
    if (remember_allowed) {
        html += "<label class=\"remember\"><input type=\"checkbox\" name=\"remember\" "
                "value=\"1\">" +
                html_escape(i18n::tr("login.remember")) + "</label>";
    }
    html += "<button type=\"submit\">" + html_escape(i18n::tr("login.submit")) + "</button>";
    if (reset_available) {
        html += "<p class=\"remember\"><a href=\"/auth/forgot\">" +
                html_escape(i18n::tr("login.forgot")) + "</a></p>";
    }
    html += "</form></body></html>";
    return html;
}

// Minimal standalone page for the password-reset flow. The login page cannot
// be reused because these forms have no `rd` and no session.
std::string simple_auth_page(const std::string& title, const std::string& body) {
    std::string html;
    html += "<!DOCTYPE html><html lang=\"" + html_escape(i18n::language_code()) +
            "\"><head><meta charset=\"utf-8\">";
    html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
    html += "<title>" + html_escape(title) + "</title><style>";
    html += "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f6f7f9;"
            "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}"
            "form{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 4px 24px "
            "rgba(0,0,0,.08);width:min(92vw,22rem)}h1{font-size:1.25rem;margin:0 0 1.25rem}"
            "label{display:block;font-size:.85rem;color:#444;margin:.75rem 0 .25rem}"
            "input{width:100%;padding:.6rem;border:1px solid #ccd;border-radius:6px;"
            "box-sizing:border-box;font-size:1rem}"
            "button{margin-top:1.25rem;width:100%;padding:.65rem;border:0;border-radius:6px;"
            "background:#14181d;color:#fff;font-size:1rem;cursor:pointer}"
            ".error{background:#fdecec;color:#a11;padding:.6rem;border-radius:6px;font-size:.85rem;"
            "margin-bottom:.5rem}.ok{background:#eaf7ee;color:#12652f;padding:.6rem;"
            "border-radius:6px;font-size:.85rem;margin-bottom:.5rem}"
            "p{font-size:.9rem;color:#444;line-height:1.5}";
    html += "</style></head><body><form method=\"post\">";
    html += "<h1>" + html_escape(title) + "</h1>";
    html += body;
    html += "</form></body></html>";
    return html;
}

std::string url_encode(std::string_view value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size() * 3);
    for (const unsigned char c : value) {
        const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
                                c == '~' || c == '/';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

// Everything the MFA page can show. The caller fills it from the service; the
// page itself stays free of policy decisions.
struct MfaPageState {
    std::string site_id;
    std::string rd;
    std::string csrf;
    std::string error;
    std::string notice;
    bool totp_enabled = false;
    bool totp_enrolled = false;
    bool recovery_enabled = false;
    std::size_t recovery_left = 0;
    bool email_otp_enabled = false;
    std::string email_masked;
    std::string pending_secret;
    std::string pending_uri;
    std::vector<std::string> new_codes;
    bool webauthn_enabled = false;
    std::size_t webauthn_credentials = 0;
    std::string webauthn_register_json;
    std::string webauthn_assert_json;
    std::string webauthn_state_cookie;
    bool clear_webauthn_cookie = false;
    std::vector<std::string> oauth_providers;
    std::string nonce;
};

std::string mfa_page(const MfaPageState& state) {
    std::string html;
    html += "<!DOCTYPE html><html lang=\"" + html_escape(i18n::language_code()) +
            "\"><head><meta charset=\"utf-8\">";
    html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
    html += "<title>" + html_escape(i18n::trf("mfa.title", state.site_id)) + "</title><style>";
    html += "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f6f7f9;"
            "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}"
            "main{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 4px 24px "
            "rgba(0,0,0,.08);width:min(92vw,26rem)}h1{font-size:1.25rem;margin:0 0 1rem}"
            "h2{font-size:.95rem;margin:1.5rem 0 .5rem}label{display:block;font-size:.85rem;"
            "color:#444;margin:.75rem 0 .25rem}"
            "input[type=text],input[type=password]{width:100%;padding:.6rem;border:1px solid "
            "#ccd;border-radius:6px;box-sizing:border-box;font-size:1rem}"
            "button{margin-top:1rem;width:100%;padding:.65rem;border:0;border-radius:6px;"
            "background:#14181d;color:#fff;font-size:1rem;cursor:pointer}"
            ".error{background:#fdecec;color:#a11;padding:.6rem;border-radius:6px;font-size:.85rem}"
            ".notice{background:#e9f7ee;color:#14532d;padding:.6rem;border-radius:6px;"
            "font-size:.85rem}.secret{font-family:ui-monospace,monospace;background:#f3f4f6;"
            "padding:.6rem;border-radius:6px;word-break:break-all;font-size:.9rem}"
            ".codes{font-family:ui-monospace,monospace;display:grid;grid-template-columns:1fr 1fr;"
            "gap:.25rem 1rem;background:#f3f4f6;padding:.75rem;border-radius:6px}"
            ".hint{font-size:.8rem;color:#666}.footer{margin-top:1.25rem;font-size:.85rem}"
            "a.button{display:block;text-align:center;margin-top:.75rem;padding:.6rem;"
            "border-radius:6px;background:#14181d;color:#fff;text-decoration:none;"
            "font-size:.95rem}";
    html += "</style></head><body><main>";
    html += "<h1>" + html_escape(i18n::trf("mfa.heading", state.site_id)) + "</h1>";
    if (!state.error.empty()) {
        html += "<div class=\"error\">" + html_escape(state.error) + "</div>";
    }
    if (!state.notice.empty()) {
        html += "<div class=\"notice\">" + html_escape(state.notice) + "</div>";
    }

    const std::string hidden = "<input type=\"hidden\" name=\"rd\" value=\"" +
                               html_escape(state.rd) + "\"><input type=\"hidden\" name=\"csrf\" value=\"" +
                               html_escape(state.csrf) + "\">";

    if (state.totp_enabled && state.totp_enrolled) {
        html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"totp\">"
                "<h2>" + html_escape(i18n::tr("mfa.totp.heading")) + "</h2>"
                "<label for=\"totp\">" + html_escape(i18n::tr("mfa.totp.label")) + "</label>"
                "<input id=\"totp\" name=\"code\" type=\"text\" inputmode=\"numeric\" "
                "autocomplete=\"one-time-code\" pattern=\"[0-9]{6}\" maxlength=\"6\" required "
                "autofocus>"
                "<button type=\"submit\">" + html_escape(i18n::tr("mfa.verify")) + "</button></form>";
    }

    if (state.totp_enabled && !state.totp_enrolled && state.pending_secret.empty()) {
        html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"enroll_totp\">"
                "<h2>" + html_escape(i18n::tr("mfa.totp.enroll.heading")) +
                "</h2><p class=\"hint\">" + html_escape(i18n::tr("mfa.totp.enroll.hint")) +
                "</p>"
                "<label for=\"enroll-password\">" + html_escape(i18n::tr("mfa.password")) +
                "</label>"
                "<input id=\"enroll-password\" name=\"password\" type=\"password\" "
                "autocomplete=\"current-password\" required>"
                "<button type=\"submit\">" +
                html_escape(i18n::tr("mfa.totp.enroll.submit")) + "</button></form>";
    }

    if (!state.pending_secret.empty()) {
        html += "<h2>" + html_escape(i18n::tr("mfa.totp.pending.heading")) + "</h2>";
        html += "<p class=\"hint\">" + html_escape(i18n::tr("mfa.totp.pending.secret_hint")) +
                "</p><div class=\"secret\">" + html_escape(state.pending_secret) + "</div>";
        html += "<p class=\"hint\">" + html_escape(i18n::tr("mfa.totp.pending.uri_hint")) +
                "</p><div class=\"secret\">" + html_escape(state.pending_uri) + "</div>";
        html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"confirm_totp\">"
                "<label for=\"confirm\">" + html_escape(i18n::tr("mfa.totp.pending.label")) +
                "</label>"
                "<input id=\"confirm\" name=\"code\" type=\"text\" inputmode=\"numeric\" "
                "autocomplete=\"one-time-code\" pattern=\"[0-9]{6}\" maxlength=\"6\" required "
                "autofocus>"
                "<button type=\"submit\">" +
                html_escape(i18n::tr("mfa.totp.pending.submit")) + "</button></form>";
    }

    if (state.recovery_enabled && state.recovery_left > 0) {
        html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"recovery\">"
                "<h2>" + html_escape(i18n::tr("mfa.recovery.heading")) +
                "</h2><p class=\"hint\">" +
                html_escape(i18n::trf("mfa.recovery.left", state.recovery_left)) + "</p>"
                "<label for=\"recovery\">" + html_escape(i18n::tr("mfa.recovery.label")) +
                "</label>"
                "<input id=\"recovery\" name=\"code\" type=\"text\" "
                "autocomplete=\"off\" required>"
                "<button type=\"submit\">" + html_escape(i18n::tr("mfa.verify")) + "</button></form>";
    }

    if (state.recovery_enabled && state.recovery_left == 0 && state.new_codes.empty()) {
        html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"new_recovery\">"
                "<h2>" + html_escape(i18n::tr("mfa.recovery.new.heading")) +
                "</h2><p class=\"hint\">" +
                html_escape(i18n::tr("mfa.recovery.new.hint")) + "</p>"
                "<label for=\"recovery-password\">" + html_escape(i18n::tr("mfa.password")) +
                "</label>"
                "<input id=\"recovery-password\" name=\"password\" type=\"password\" "
                "autocomplete=\"current-password\" required>"
                "<button type=\"submit\">" + html_escape(i18n::tr("mfa.generate")) +
                "</button></form>";
    }

    if (!state.new_codes.empty()) {
        html += "<h2>" + html_escape(i18n::tr("mfa.recovery.codes.heading")) +
                "</h2><p class=\"hint\">" +
                html_escape(i18n::tr("mfa.recovery.codes.hint")) + "</p>";
        html += "<div class=\"codes\">";
        for (const std::string& code : state.new_codes) {
            html += "<span>" + html_escape(code) + "</span>";
        }
        html += "</div>";
    }

    if (state.email_otp_enabled) {
        html += "<h2>" + html_escape(i18n::tr("mfa.email.heading")) + "</h2>";
        if (state.email_masked.empty()) {
            html += "<p class=\"hint\">" + html_escape(i18n::tr("mfa.email.no_mailbox")) + "</p>";
        } else {
            html += "<p class=\"hint\">" +
                    html_escape(i18n::trf("mfa.email.sent_hint", state.email_masked)) + "</p>";
            html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                    "<input type=\"hidden\" name=\"action\" value=\"email_otp_send\">"
                    "<button type=\"submit\">" + html_escape(i18n::tr("mfa.email.send")) +
                    "</button></form>";
            html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                    "<input type=\"hidden\" name=\"action\" value=\"email_otp\">"
                    "<label for=\"email-code\">" + html_escape(i18n::tr("mfa.email.label")) +
                    "</label>"
                    "<input id=\"email-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" "
                    "autocomplete=\"one-time-code\" pattern=\"[0-9]{6}\" maxlength=\"6\" "
                    "required><button type=\"submit\">" + html_escape(i18n::tr("mfa.verify")) +
                    "</button></form>";
        }
    }

    if (state.webauthn_enabled) {
        html += "<h2>" + html_escape(i18n::tr("mfa.webauthn.heading")) + "</h2>";
        const bool registering = !state.webauthn_register_json.empty();
        const std::string options_json =
            registering ? state.webauthn_register_json : state.webauthn_assert_json;
        if (!options_json.empty()) {
            html += "<p class=\"hint\">" +
                    html_escape(i18n::tr("mfa.webauthn.follow_hint")) + "</p>";
            html += "<input type=\"hidden\" id=\"webauthn-options\" value=\"" +
                    html_escape(options_json) + "\">";
            html += "<p id=\"webauthn-status\" class=\"hint\">" +
                    html_escape(i18n::tr("mfa.webauthn.waiting")) + "</p>";
            html += "<form id=\"webauthn-finish\" method=\"post\" action=\"/auth/mfa\">" +
                    hidden + "<input type=\"hidden\" name=\"action\" value=\"" +
                    (registering ? "webauthn_register" : "webauthn_assert") +
                    "\"><input type=\"hidden\" id=\"webauthn-credential\" "
                    "name=\"credential\" value=\"\"></form>";
            html += webauthn_script(registering, state.nonce);
        } else if (state.webauthn_credentials > 0) {
            html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                    "<input type=\"hidden\" name=\"action\" value=\"webauthn_begin_assert\">"
                    "<p class=\"hint\">" +
                    html_escape(i18n::trf("mfa.webauthn.bound_count",
                                          state.webauthn_credentials)) +
                    "</p>"
                    "<button type=\"submit\">" +
                    html_escape(i18n::tr("mfa.webauthn.verify")) + "</button></form>";
        } else {
            html += "<form method=\"post\" action=\"/auth/mfa\">" + hidden +
                    "<input type=\"hidden\" name=\"action\" value=\"webauthn_begin_register\">"
                    "<p class=\"hint\">" +
                    html_escape(i18n::tr("mfa.webauthn.enroll_hint")) + "</p>"
                    "<label for=\"webauthn-password\">" + html_escape(i18n::tr("mfa.password")) +
                    "</label>"
                    "<input id=\"webauthn-password\" name=\"password\" type=\"password\" "
                    "autocomplete=\"current-password\" required>"
                    "<label for=\"webauthn-label\">" +
                    html_escape(i18n::tr("mfa.webauthn.label")) + "</label>"
                    "<input id=\"webauthn-label\" name=\"label\" type=\"text\" "
                    "autocomplete=\"off\" placeholder=\"" +
                    html_escape(i18n::tr("mfa.webauthn.placeholder")) + "\">"
                    "<button type=\"submit\">" +
                    html_escape(i18n::tr("mfa.webauthn.enroll_submit")) + "</button></form>";
        }
    }

    if (!state.oauth_providers.empty()) {
        html += "<h2>" + html_escape(i18n::tr("mfa.oauth.heading")) + "</h2>";
        html += "<p class=\"hint\">" + html_escape(i18n::tr("mfa.oauth.hint")) + "</p>";
        for (const std::string& provider : state.oauth_providers) {
            html += "<p><a class=\"button\" href=\"/auth/oauth/start?provider=" +
                    url_encode(provider) + "&rd=" + url_encode(state.rd) + "\">" +
                    html_escape(i18n::trf("mfa.oauth.bind", provider)) + "</a></p>";
        }
    }

    const bool any_option = (state.totp_enabled && state.totp_enrolled) ||
                            (state.totp_enabled && !state.totp_enrolled) ||
                            !state.pending_secret.empty() || !state.new_codes.empty() ||
                            (state.recovery_enabled && state.recovery_left > 0) ||
                            (state.recovery_enabled && state.recovery_left == 0) ||
                            state.email_otp_enabled || state.webauthn_enabled ||
                            !state.oauth_providers.empty();
    if (!any_option) {
        html += "<p class=\"hint\">" + html_escape(i18n::tr("mfa.no_methods")) + "</p>";
    }

    html += "<div class=\"footer\"><a href=\"/auth/logout\">" +
            html_escape(i18n::tr("common.logout")) + "</a></div>";
    html += "</main></body></html>";
    return html;
}

struct ManagePageState {
    std::string site_id;
    std::string rd;
    std::string csrf;
    std::string username;
    int score = 0;
    std::string error;
    std::string notice;
    bool totp_enabled = false;
    bool totp_enrolled = false;
    bool recovery_enabled = false;
    std::size_t recovery_left = 0;
    std::vector<std::string> new_codes;
    bool webauthn_enabled = false;
    std::vector<auth::WebAuthnCredentialInfo> credentials;
    std::string webauthn_register_json;
    std::string webauthn_state_cookie;
    bool clear_webauthn_cookie = false;
    std::vector<std::string> oauth_providers;
    std::vector<auth::OAuthIdentityInfo> oauth_identities;
    std::string nonce;
};

std::string manage_page(const ManagePageState& state) {
    std::string html;
    html += "<!DOCTYPE html><html lang=\"" + html_escape(i18n::language_code()) +
            "\"><head><meta charset=\"utf-8\">";
    html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
    html += "<title>" + html_escape(i18n::trf("manage.title", state.site_id)) + "</title><style>";
    html += "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f6f7f9;"
            "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}"
            "main{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 4px 24px "
            "rgba(0,0,0,.08);width:min(92vw,28rem)}h1{font-size:1.25rem;margin:0 0 .25rem}"
            "h2{font-size:.95rem;margin:1.5rem 0 .5rem;border-top:1px solid #eee;padding-top:1rem}"
            ".meta{color:#666;font-size:.85rem;margin-bottom:.5rem}"
            "label{display:block;font-size:.85rem;color:#444;margin:.6rem 0 .25rem}"
            "input[type=text],input[type=password]{width:100%;padding:.55rem;border:1px solid "
            "#ccd;border-radius:6px;box-sizing:border-box;font-size:1rem}"
            "button{margin-top:.9rem;width:100%;padding:.6rem;border:0;border-radius:6px;"
            "background:#14181d;color:#fff;font-size:.95rem;cursor:pointer}"
            ".danger{background:#a11}.error{background:#fdecec;color:#a11;padding:.6rem;"
            "border-radius:6px;font-size:.85rem}.notice{background:#e9f7ee;color:#14532d;"
            "padding:.6rem;border-radius:6px;font-size:.85rem}"
            ".hint{font-size:.8rem;color:#666}.codes{font-family:ui-monospace,monospace;"
            "display:grid;grid-template-columns:1fr 1fr;gap:.25rem 1rem;background:#f3f4f6;"
            "padding:.75rem;border-radius:6px}.check{display:flex;align-items:center;gap:.4rem;"
            "font-size:.85rem;color:#444;margin-top:.75rem}.footer{margin-top:1.25rem;"
            "font-size:.85rem;display:flex;gap:1rem}"
            "a.button{display:block;text-align:center;margin-top:.75rem;padding:.6rem;"
            "border-radius:6px;background:#14181d;color:#fff;text-decoration:none;"
            "font-size:.95rem}";
    html += "</style></head><body><main>";
    html += "<h1>" + html_escape(i18n::trf("manage.heading", state.site_id)) + "</h1>";
    html += "<div class=\"meta\">" +
            html_escape(i18n::trf("manage.score", state.username, state.score)) + "</div>";
    if (!state.error.empty()) {
        html += "<div class=\"error\">" + html_escape(state.error) + "</div>";
    }
    if (!state.notice.empty()) {
        html += "<div class=\"notice\">" + html_escape(state.notice) + "</div>";
    }

    const std::string hidden = "<input type=\"hidden\" name=\"rd\" value=\"" +
                               html_escape(state.rd) + "\"><input type=\"hidden\" name=\"csrf\" value=\"" +
                               html_escape(state.csrf) + "\">";

    html += "<form method=\"post\" action=\"/auth/manage\">" + hidden +
            "<input type=\"hidden\" name=\"action\" value=\"change_password\">"
            "<h2>" + html_escape(i18n::tr("manage.change_password.heading")) + "</h2>"
            "<label for=\"old-password\">" + html_escape(i18n::tr("manage.old_password")) +
            "</label>"
            "<input id=\"old-password\" name=\"old_password\" type=\"password\" "
            "autocomplete=\"current-password\" required>"
            "<label for=\"new-password\">" + html_escape(i18n::tr("manage.new_password")) +
            "</label>"
            "<input id=\"new-password\" name=\"new_password\" type=\"password\" "
            "autocomplete=\"new-password\" required>"
            "<label for=\"confirm-password\">" +
            html_escape(i18n::tr("manage.confirm_password")) + "</label>"
            "<input id=\"confirm-password\" name=\"confirm_password\" type=\"password\" "
            "autocomplete=\"new-password\" required>"
            "<label class=\"check\"><input type=\"checkbox\" name=\"logout_others\" "
            "value=\"1\">" + html_escape(i18n::tr("manage.logout_others")) + "</label>"
            "<button type=\"submit\">" + html_escape(i18n::tr("manage.update_password")) +
            "</button></form>";

    if (state.totp_enabled && state.totp_enrolled) {
        html += "<form method=\"post\" action=\"/auth/manage\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"unbind_totp\">"
                "<h2>" + html_escape(i18n::tr("manage.unbind_totp.heading")) +
                "</h2><p class=\"hint\">" +
                html_escape(i18n::tr("manage.unbind_totp.hint")) + "</p>"
                "<label for=\"unbind-password\">" + html_escape(i18n::tr("mfa.password")) +
                "</label>"
                "<input id=\"unbind-password\" name=\"password\" type=\"password\" "
                "autocomplete=\"current-password\" required>"
                "<button class=\"danger\" type=\"submit\">" +
                html_escape(i18n::tr("manage.unbind_totp.submit")) + "</button></form>";
    }

    if (state.recovery_enabled) {
        html += "<form method=\"post\" action=\"/auth/manage\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"new_recovery\">"
                "<h2>" + html_escape(i18n::tr("manage.recovery.heading")) +
                "</h2><p class=\"hint\">" +
                html_escape(i18n::trf("manage.recovery.left", state.recovery_left)) + "</p>"
                "<label for=\"recovery-password\">" + html_escape(i18n::tr("mfa.password")) +
                "</label>"
                "<input id=\"recovery-password\" name=\"password\" type=\"password\" "
                "autocomplete=\"current-password\" required>"
                "<button type=\"submit\">" +
                html_escape(i18n::tr("manage.recovery.regenerate")) + "</button></form>";
    }

    if (!state.new_codes.empty()) {
        html += "<p class=\"hint\">" + html_escape(i18n::tr("mfa.recovery.codes.hint")) +
                "</p><div class=\"codes\">";
        for (const std::string& code : state.new_codes) {
            html += "<span>" + html_escape(code) + "</span>";
        }
        html += "</div>";
    }

    if (state.webauthn_enabled) {
        html += "<h2>" + html_escape(i18n::tr("manage.webauthn.heading")) + "</h2>";
        if (!state.webauthn_register_json.empty()) {
            html += "<p class=\"hint\">" +
                    html_escape(i18n::tr("manage.webauthn.follow_hint")) + "</p>";
            html += "<input type=\"hidden\" id=\"webauthn-options\" value=\"" +
                    html_escape(state.webauthn_register_json) + "\">";
            html += "<p id=\"webauthn-status\" class=\"hint\">" +
                    html_escape(i18n::tr("mfa.webauthn.waiting")) + "</p>";
            html += "<form id=\"webauthn-finish\" method=\"post\" action=\"/auth/manage\">" +
                    hidden +
                    "<input type=\"hidden\" name=\"action\" value=\"webauthn_register\">"
                    "<input type=\"hidden\" id=\"webauthn-credential\" name=\"credential\" "
                    "value=\"\"></form>";
            html += webauthn_script(true, state.nonce);
        } else {
            html += "<form method=\"post\" action=\"/auth/manage\">" + hidden +
                    "<input type=\"hidden\" name=\"action\" value=\"webauthn_begin_register\">"
                    "<label for=\"webauthn-password\">" + html_escape(i18n::tr("mfa.password")) +
                    "</label>"
                    "<input id=\"webauthn-password\" name=\"password\" type=\"password\" "
                    "autocomplete=\"current-password\" required>"
                    "<label for=\"webauthn-label\">" +
                    html_escape(i18n::tr("mfa.webauthn.label")) + "</label>"
                    "<input id=\"webauthn-label\" name=\"label\" type=\"text\" "
                    "autocomplete=\"off\" placeholder=\"" +
                    html_escape(i18n::tr("manage.webauthn.placeholder")) + "\">"
                    "<button type=\"submit\">" +
                    html_escape(i18n::tr("manage.webauthn.enroll_submit")) +
                    "</button></form>";
        }
        for (const auth::WebAuthnCredentialInfo& credential : state.credentials) {
            html += "<div class=\"meta\">" + html_escape(credential.label) + " · " +
                    html_escape(credential.rp_id) + " · " +
                    html_escape(i18n::trf("manage.bound_at",
                                          format_time(credential.created_at)));
            if (credential.last_used_at > 0) {
                html += " · " +
                        html_escape(i18n::trf("manage.last_used",
                                              format_time(credential.last_used_at)));
            }
            html += "</div>";
            html += "<form method=\"post\" action=\"/auth/manage\">" + hidden +
                    "<input type=\"hidden\" name=\"action\" value=\"webauthn_remove\">"
                    "<input type=\"hidden\" name=\"credential_id\" value=\"" +
                    html_escape(credential.id) + "\">"
                    "<label for=\"remove-password-" + html_escape(credential.id) +
                    "\">" + html_escape(i18n::tr("mfa.password")) + "</label>"
                    "<input id=\"remove-password-" + html_escape(credential.id) +
                    "\" name=\"password\" type=\"password\" "
                    "autocomplete=\"current-password\" required>"
                    "<button class=\"danger\" type=\"submit\">" +
                    html_escape(i18n::tr("manage.remove_passkey")) + "</button></form>";
        }
    }

    if (!state.oauth_providers.empty()) {
        html += "<h2>" + html_escape(i18n::tr("mfa.oauth.heading")) + "</h2>";
        html += "<p class=\"hint\">" + html_escape(i18n::tr("manage.oauth.hint")) + "</p>";
        for (const std::string& provider : state.oauth_providers) {
            html += "<p><a class=\"button\" href=\"/auth/oauth/start?provider=" +
                    url_encode(provider) + "&rd=" + url_encode(state.rd) + "\">" +
                    html_escape(i18n::trf("mfa.oauth.bind", provider)) + "</a></p>";
        }
    }
    for (const auth::OAuthIdentityInfo& identity : state.oauth_identities) {
        html += "<div class=\"meta\">" + html_escape(identity.provider);
        if (!identity.email.empty()) {
            html += " · " + html_escape(identity.email);
        }
        html += " · " +
                html_escape(i18n::trf("manage.bound_at", format_time(identity.linked_at)));
        if (identity.auto_linked) {
            html += " · " + html_escape(i18n::tr("manage.oauth.auto_linked"));
        }
        html += "</div>";
        html += "<form method=\"post\" action=\"/auth/manage\">" + hidden +
                "<input type=\"hidden\" name=\"action\" value=\"oauth_unlink\">"
                "<input type=\"hidden\" name=\"identity_id\" value=\"" +
                html_escape(identity.id) + "\">"
                "<label for=\"oauth-password-" + html_escape(identity.id) +
                "\">" + html_escape(i18n::tr("mfa.password")) + "</label>"
                "<input id=\"oauth-password-" + html_escape(identity.id) +
                "\" name=\"password\" type=\"password\" "
                "autocomplete=\"current-password\" required>"
                "<button class=\"danger\" type=\"submit\">" +
                html_escape(i18n::trf("manage.oauth.unlink", identity.provider)) +
                "</button></form>";
    }

    html += "<div class=\"footer\"><a href=\"" + html_escape(state.rd) + "\">" +
            html_escape(i18n::tr("manage.back")) + "</a><a href=\"/auth/logout\">" +
            html_escape(i18n::tr("common.logout")) + "</a></div>";
    html += "</main></body></html>";
    return html;
}

std::string display_site_id(const config::Site& site) { return site.id; }

struct RequestInfo {
    std::string path;
    std::string query;
    std::string peer;
};

std::string request_language(const http::request<http::string_body>& request,
                             std::string_view query) {
    for (const auto& [key, value] : parse_form(query)) {
        if (key == "lang") {
            const std::string tag = i18n::normalize_language_tag(value);
            if (!tag.empty()) return tag;
        }
    }
    const auto& cookie_header = request[http::field::cookie];
    if (!cookie_header.empty()) {
        if (const auto value = cookie_value(
                std::string_view(cookie_header.data(), cookie_header.size()), "sha_lang")) {
            const std::string tag = i18n::normalize_language_tag(*value);
            if (!tag.empty()) return tag;
        }
    }
    const std::string accept = std::string(request[http::field::accept_language]);
    return i18n::negotiate_accept_language(accept);
}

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
    HttpSession(Socket socket, runtime::Manager& manager, std::string default_site)
        : socket_(std::move(socket)),
          manager_(manager),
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
        request_started_ = now_ms();
        request_id_ = crypto::random_token(8);
        request_site_.clear();
        request_ns_.clear();
        request_user_.clear();
        request_path_.clear();
        request_ip_.clear();
        try {
            response_ = handle(request_);
        } catch (const std::exception& failure) {
            // A bug or a database failure must not take the whole service down.
            response_ = make_response(http::status::internal_server_error, request_.version(),
                                      "internal error", "text/plain; charset=utf-8");
            log::write(log::Level::Error, "request failed",
                       {{"request_id", request_id_},
                        {"method", std::string(request_.method_string())},
                        {"path", request_path_},
                        {"error", failure.what()}});
        }
        if (!request_id_.empty()) {
            response_.set("X-Request-Id", request_id_);
        }
        metrics::record_http(static_cast<unsigned>(response_.result_int()));
        log_access();
        response_.keep_alive(request_.keep_alive());
        response_.prepare_payload();

        http::async_write(socket_, response_,
                          [self = this->shared_from_this()](beast::error_code write_error,
                                                            std::size_t) {
                              self->on_write(write_error);
                          });
    }

    void log_access() {
        const int status = response_.result_int();
        const log::Level level = status >= 500   ? log::Level::Error
                                 : status >= 400 ? log::Level::Warn
                                                 : log::Level::Info;
        std::vector<log::Field> fields = {
            {"request_id", request_id_},
            {"method", std::string(request_.method_string())},
            {"path", request_path_},
            {"status", std::to_string(status)},
            {"duration_ms", std::to_string(now_ms() - request_started_)},
            {"ip", request_ip_},
        };
        if (!request_site_.empty()) {
            fields.push_back({"site", request_site_});
        }
        if (!request_ns_.empty()) {
            fields.push_back({"ns", request_ns_});
        }
        if (!request_user_.empty()) {
            fields.push_back({"user", request_user_});
        }
        log::write(level, "request", fields);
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
        // Snapshot the live service: a reload swaps the manager's pointer but
        // never invalidates the one this request already holds.
        service_ = manager_.service();
        RequestInfo info;
        const std::string target(request.target());
        const std::size_t question = target.find('?');
        info.path = target.substr(0, question == std::string::npos ? target.size() : question);
        info.query = question == std::string::npos ? "" : target.substr(question + 1);
        info.peer = socket_peer(socket_);
        request_path_ = info.path;
        i18n::LanguageScope language(request_language(request, info.query));

        auth::RequestContext context;
        context.ip = client_ip(request, info.peer);
        context.user_agent = std::string(request[http::field::user_agent]);
        context.remember = false;
        request_ip_ = context.ip;

        const config::Site* site = resolve_site(request);
        if (site != nullptr) {
            request_site_ = site->id;
            request_ns_ = site->ns;
        }
        const unsigned version = request.version();

        if (info.path == "/auth/health") {
            return make_response(http::status::ok, version, "ok", "text/plain; charset=utf-8");
        }

        // Without a trusted client address every unix-socket request shares
        // one rate-limit bucket ("unix"), so one attacker can lock out all
        // users. Sites that sit behind a proxy can require the header.
        if (service_->config().server.trust_forwarded_headers &&
            service_->config().server.require_forwarded_for &&
            std::string(request["X-Forwarded-For"]).empty()) {
            return make_response(http::status::bad_request, version,
                                 "X-Forwarded-For is required", "text/plain; charset=utf-8");
        }
        if (info.path == "/auth/oauth/start") {
            if (request.method() != http::verb::get) {
                return make_response(http::status::method_not_allowed, version,
                                     "method not allowed", "text/plain; charset=utf-8");
            }
            return start_external_login(site, info.query, version, request);
        }
        if (info.path == "/auth/oauth/callback") {
            if (request.method() != http::verb::get) {
                return make_response(http::status::method_not_allowed, version,
                                     "method not allowed", "text/plain; charset=utf-8");
            }
            return finish_external_login(info.query, context, version, request);
        }
        if (info.path == "/auth/forgot") {
            if (site == nullptr || site->mode != config::SiteMode::Mixed) {
                return make_response(http::status::not_found, version, "unknown site",
                                     "text/plain; charset=utf-8");
            }
            if (request.method() == http::verb::get) {
                return show_forgot(*site, version, request);
            }
            if (request.method() == http::verb::post) {
                return submit_forgot(*site, request, context, version);
            }
            return make_response(http::status::method_not_allowed, version, "method not allowed",
                                 "text/plain; charset=utf-8");
        }
        if (info.path == "/auth/reset") {
            // The link may be followed on any host that serves the site, and
            // the mailed URL names the site explicitly.
            const config::Site* reset_site = site;
            if (const auto id = form_or_query(info.query, "site"); id.has_value()) {
                const config::Site* named = service_->config().find_site(*id);
                if (named == nullptr) {
                    return make_response(http::status::not_found, version, "unknown site",
                                         "text/plain; charset=utf-8");
                }
                reset_site = named;
            }
            if (reset_site == nullptr || reset_site->mode != config::SiteMode::Mixed) {
                return make_response(http::status::not_found, version, "unknown site",
                                     "text/plain; charset=utf-8");
            }
            if (request.method() == http::verb::get) {
                return show_reset(*reset_site, info.query, version, request);
            }
            if (request.method() == http::verb::post) {
                return submit_reset(*reset_site, request, info.query, context, version);
            }
            return make_response(http::status::method_not_allowed, version, "method not allowed",
                                 "text/plain; charset=utf-8");
        }
        if (info.path == "/auth/login") {
            if (site == nullptr || site->mode == config::SiteMode::Basic) {
                return make_response(http::status::not_found, version, "unknown site",
                                     "text/plain; charset=utf-8");
            }
            if (site->mode == config::SiteMode::ExternalOAuth) {
                if (request.method() != http::verb::get) {
                    return make_response(http::status::method_not_allowed, version,
                                         "method not allowed", "text/plain; charset=utf-8");
                }
                const std::string rd =
                    safe_redirect(form_or_query(info.query, "rd").value_or("/"));
                // An existing external session must not trigger another trip
                // through the provider.
                const std::string existing = session_cookie(*site, request);
                if (!existing.empty() &&
                    service_->authorize(*site, existing, rd, context, now_ms()).status ==
                        auth::AuthzStatus::Allow) {
                    return redirect_response(rd, version);
                }
                return redirect_response("/auth/oauth/start?rd=" + url_encode(rd), version);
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
        if (info.path == "/auth/mfa") {
            if (site == nullptr || site->mode != config::SiteMode::Mixed) {
                return make_response(http::status::not_found, version, "unknown site",
                                     "text/plain; charset=utf-8");
            }
            if (request.method() == http::verb::get) {
                return show_mfa(*site, request, info.query, context, version);
            }
            if (request.method() == http::verb::post) {
                return submit_mfa(*site, request, context, version);
            }
            return make_response(http::status::method_not_allowed, version, "method not allowed",
                                 "text/plain; charset=utf-8");
        }
        if (info.path == "/auth/manage") {
            if (site == nullptr || site->mode != config::SiteMode::Mixed) {
                return make_response(http::status::not_found, version, "unknown site",
                                     "text/plain; charset=utf-8");
            }
            if (request.method() == http::verb::get) {
                return show_manage(*site, request, info.query, context, version);
            }
            if (request.method() == http::verb::post) {
                return submit_manage(*site, request, context, version);
            }
            return make_response(http::status::method_not_allowed, version, "method not allowed",
                                 "text/plain; charset=utf-8");
        }
        if (info.path == "/auth/logout") {
            if (request.method() == http::verb::get) {
                return logout_page(site, request, info.query, version);
            }
            if (request.method() == http::verb::post) {
                return logout(site, request, context, version);
            }
            return make_response(http::status::method_not_allowed, version, "method not allowed",
                                 "text/plain; charset=utf-8");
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
        const auto& server = service_->config().server;
        // A dedicated socket unambiguously identifies one site, regardless of
        // the Host header nginx forwards for a unix socket. It also wins over
        // X-Auth-Site so a caller cannot pick another site on that socket.
        if (!default_site_.empty()) {
            for (const config::Site& site : service_->config().sites) {
                if (site.id == default_site_) {
                    return &site;
                }
            }
            return nullptr;
        }

        const std::string host = std::string(request[http::field::host]);
        const config::Site* by_host = host.empty() ? nullptr : service_->site_for_host(host);

        if (server.trust_forwarded_headers) {
            const std::string explicit_site = std::string(request["X-Auth-Site"]);
            if (!explicit_site.empty()) {
                const config::Site* named = nullptr;
                for (const config::Site& site : service_->config().sites) {
                    if (site.id == explicit_site) {
                        named = &site;
                        break;
                    }
                }
                if (named == nullptr) {
                    return nullptr;
                }
                // When Host already names a site, both must agree; otherwise a
                // caller could apply another site's policy to this request.
                if (by_host != nullptr && by_host != named) {
                    return nullptr;
                }
                return named;
            }
        }
        return by_host;
    }

    // Only the reverse proxy in front of us may name the client. Which end of
    // X-Forwarded-For holds the real address depends on the proxy: `$remote_addr`
    // sends one entry, `$proxy_add_x_forwarded_for` appends, leaving the client's
    // own header first (spoofable) and the real peer last.
    std::string client_ip(const http::request<http::string_body>& request,
                          std::string_view fallback) const {
        const auto& server = service_->config().server;
        if (!server.trust_forwarded_headers) {
            return std::string(fallback);
        }
        const std::string forwarded = std::string(request["X-Forwarded-For"]);
        if (forwarded.empty()) {
            return std::string(fallback);
        }
        if (server.forwarded_for == config::ForwardedForMode::First) {
            const std::size_t comma = forwarded.find(',');
            const std::string first =
                trim(std::string_view(forwarded).substr(0, comma == std::string::npos
                                                              ? forwarded.size()
                                                              : comma));
            if (!first.empty()) {
                return first;
            }
            return std::string(fallback);
        }
        const std::size_t comma = forwarded.rfind(',');
        const std::string last =
            trim(comma == std::string::npos ? std::string_view(forwarded)
                                            : std::string_view(forwarded).substr(comma + 1));
        return last.empty() ? std::string(fallback) : last;
    }

    std::string session_cookie(const config::Site& site,
                               const http::request<http::string_body>& request) const {
        const auto header = request[http::field::cookie];
        if (header.empty()) {
            return {};
        }
        const auto value = cookie_value(std::string_view(header.data(), header.size()),
                                        service_->cookie_name(site));
        return value.value_or(std::string{});
    }

    // Only trust X-Forwarded-Proto when the deployment has a trusted proxy in
    // front. Otherwise a direct client could claim https and be handed
    // Secure/__Host- cookies it can never send back.
    bool request_is_secure(const http::request<http::string_body>& request) const {
        return service_ != nullptr && service_->config().server.trust_forwarded_headers &&
               forwarded_proto_is_https(request);
    }

    http::response<http::string_body> show_login(const config::Site& site, std::string_view query,
                                                 const auth::RequestContext& context,
                                                 unsigned version,
                                                 const http::request<http::string_body>& request) {
        const std::string rd = safe_redirect(form_or_query(query, "rd").value_or("/"));

        const std::string existing = session_cookie(site, request);
        if (!existing.empty()) {
            const auto now = now_ms();
            const auto result = service_->authorize(site, existing, rd, context, now);
            if (result.status == auth::AuthzStatus::Allow) {
                return redirect_response(rd, version);
            }
            // A password-only session that is below the target threshold needs
            // another factor, not the login form again.
            if (result.status == auth::AuthzStatus::LoginRequired &&
                !result.session.id.empty() && service_->mfa_for(site) != nullptr) {
                return redirect_response("/auth/mfa?rd=" + url_encode(rd), version);
            }
        }

        const std::string csrf = csrf_token(request);
        const bool secure = request_is_secure(request);
        auto response = make_response(http::status::ok, version,
                                      login_page(display_site_id(site), rd, csrf, "",
                                                 site.mode != config::SiteMode::Basic,
                                                 service_->config().smtp.has_value()),
                                      "text/html; charset=utf-8");
        set_csrf_cookie(response, csrf, secure);
        response.set("Content-Security-Policy",
                     "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
        response.set("X-Frame-Options", "DENY");
        response.set("Referrer-Policy", "no-referrer");
        response.set("Cache-Control", "no-store");
        return response;
    }

    // CSRF tokens live in a cookie the attacker's origin cannot write: the
    // `__Host-` prefix pins the cookie to this exact host and forbids a
    // Domain attribute, so a sibling subdomain cannot plant one. Over plain
    // HTTP the prefix is unavailable (it requires Secure), hence the plain
    // fallback name.
    static std::string csrf_cookie_name(bool secure) {
        return secure ? "__Host-sha_csrf" : "sha_csrf";
    }

    static bool valid_csrf_token(std::string_view token) {
        if (token.size() < 16 || token.size() > 128) {
            return false;
        }
        for (const char c : token) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    static std::string read_csrf_cookie(const http::request<http::string_body>& request,
                                       bool secure) {
        const auto& header = request[http::field::cookie];
        const std::string_view view(header.data(), header.size());
        // On TLS only the `__Host-` cookie is authoritative: a sibling
        // subdomain can set `sha_csrf` with Domain=.example.com, but cannot
        // set a `__Host-` cookie.
        if (secure) {
            return cookie_value(view, "__Host-sha_csrf").value_or(std::string{});
        }
        if (const auto value = cookie_value(view, "sha_csrf")) {
            return *value;
        }
        if (const auto value = cookie_value(view, "__Host-sha_csrf")) {
            return *value;
        }
        return {};
    }

    // Reuse the token already in the browser instead of minting a new one on
    // every page load: rotating it made a second tab silently invalidate the
    // first one's form.
    std::string csrf_token(const http::request<http::string_body>& request) const {
        const std::string current = read_csrf_cookie(request, request_is_secure(request));
        return valid_csrf_token(current) ? current : crypto::random_token(16);
    }

    void set_csrf_cookie(http::response<http::string_body>& response, std::string_view token,
                         bool secure) const {
        response.insert(http::field::set_cookie,
                        cookie_header(csrf_cookie_name(secure), token, "/", std::nullopt, secure,
                                      true));
    }

    // A POST that came from another origin is refused. Browsers always send
    // Origin on cross-origin POSTs and Sec-Fetch-Site on every request; a
    // command-line client sends neither, which keeps scripts working.
    static bool request_origin_ok(const http::request<http::string_body>& request) {
        const std::string fetch_site(request["Sec-Fetch-Site"]);
        if (!fetch_site.empty() && fetch_site != "same-origin" && fetch_site != "none") {
            return false;
        }
        const std::string origin(request["Origin"]);
        if (origin.empty()) {
            return true;
        }
        if (origin == "null") {
            return false;
        }
        const std::size_t scheme = origin.find("://");
        if (scheme == std::string::npos) {
            return false;
        }
        std::string origin_host = origin.substr(scheme + 3);
        const std::size_t slash = origin_host.find_first_of("/?#");
        if (slash != std::string::npos) {
            origin_host.resize(slash);
        }
        std::string host = first_header_value(request[http::field::host]);
        if (host.empty()) {
            return false;
        }
        std::transform(origin_host.begin(), origin_host.end(), origin_host.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        std::transform(host.begin(), host.end(), host.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return origin_host == host;
    }

    bool csrf_valid(const http::request<http::string_body>& request, const Form& form) const {
        const std::string csrf_cookie = read_csrf_cookie(request, request_is_secure(request));
        const std::string csrf_field = form_field(form, "csrf").value_or(std::string{});
        return valid_csrf_token(csrf_cookie) && !csrf_field.empty() &&
               crypto::constant_time_equal(csrf_cookie, csrf_field) && request_origin_ok(request);
    }

    // A rejected POST gets an explanation and a way back instead of a bare
    // "403 csrf validation failed" that a user cannot act on.
    http::response<http::string_body> csrf_failure(
        const http::request<http::string_body>& request, const std::string& back,
        unsigned version) {
        std::string body = "<div class=\"error\">" +
                           html_escape(i18n::tr("csrf.error")) + "</div>";
        body += "<p><a href=\"" + html_escape(back.empty() ? "/" : back) + "\">" +
                html_escape(i18n::tr("common.back")) + "</a></p>";
        auto response = auth_page_response(
            simple_auth_page(i18n::tr("csrf.title"), body), version,
            request_is_secure(request), false);
        response.result(http::status::forbidden);
        return response;
    }

    // Shared response for the password-reset pages: fresh CSRF cookie, no
    // inline script and no framing.
    http::response<http::string_body> auth_page_response(std::string html, unsigned version,
                                                         bool secure, bool set_csrf,
                                                         std::string_view csrf = {}) {
        auto response = make_response(http::status::ok, version, std::move(html),
                                      "text/html; charset=utf-8");
        if (set_csrf) {
            set_csrf_cookie(response, csrf, secure);
        }
        response.set("Content-Security-Policy",
                     "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
        response.set("X-Frame-Options", "DENY");
        response.set("Referrer-Policy", "no-referrer");
        response.set("Cache-Control", "no-store");
        return response;
    }

    // Error page for a failed login: same look and headers as the form, and a
    // fresh copy of the CSRF cookie so a retry in the same tab still works.
    http::response<http::string_body> login_error(const config::Site& site, const std::string& rd,
                                                  const std::string& csrf,
                                                  const std::string& error,
                                                  http::status status, unsigned version,
                                                  bool secure) {
        auto response = make_response(status, version,
                                      login_page(display_site_id(site), rd, csrf, error,
                                                 site.mode != config::SiteMode::Basic),
                                      "text/html; charset=utf-8");
        set_csrf_cookie(response, csrf, secure);
        response.set("Content-Security-Policy",
                     "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
        response.set("X-Frame-Options", "DENY");
        response.set("Referrer-Policy", "no-referrer");
        response.set("Cache-Control", "no-store");
        return response;
    }

    http::response<http::string_body> show_forgot(const config::Site& site, unsigned version,
                                                  const http::request<http::string_body>& request) {
        const std::string csrf = csrf_token(request);
        std::string body;
        body += "<input type=\"hidden\" name=\"csrf\" value=\"" + html_escape(csrf) + "\">";
        body += "<p>" + html_escape(i18n::tr("reset.forgot.hint")) + "</p>";
        body += "<label for=\"identifier\">" +
                html_escape(i18n::tr("reset.identifier_label")) + "</label>";
        body += "<input id=\"identifier\" name=\"identifier\" type=\"text\" required autofocus>";
        body += "<button type=\"submit\">" + html_escape(i18n::tr("reset.send_link")) +
                "</button>";
        return auth_page_response(
            simple_auth_page(i18n::trf("reset.page_title", display_site_id(site)), body),
            version, request_is_secure(request), true, csrf);
    }

    http::response<http::string_body> submit_forgot(
        const config::Site& site, const http::request<http::string_body>& request,
        const auth::RequestContext& context, unsigned version) {
        const Form form = parse_form(request.body());
        if (!csrf_valid(request, form)) {
            return csrf_failure(request, "/auth/login", version);
        }
        const std::string identifier = form_field(form, "identifier").value_or(std::string{});
        const auto result =
            service_->request_password_reset(site, identifier, context, now_ms());

        std::string message;
        std::string css_class;
        switch (result.status) {
            case auth::PasswordResetRequestResult::Status::Ok:
                css_class = "ok";
                message = i18n::tr("reset.sent");
                break;
            case auth::PasswordResetRequestResult::Status::RateLimited:
                css_class = "error";
                message = i18n::tr("reset.rate_limited");
                break;
            case auth::PasswordResetRequestResult::Status::NotConfigured:
                css_class = "error";
                message = i18n::tr("reset.not_configured");
                break;
            case auth::PasswordResetRequestResult::Status::Internal:
                css_class = "error";
                message = i18n::tr("reset.send_failed");
                break;
        }

        const std::string csrf = csrf_token(request);
        std::string body;
        body += "<input type=\"hidden\" name=\"csrf\" value=\"" + html_escape(csrf) + "\">";
        body += "<div class=\"" + css_class + "\">" + html_escape(message) + "</div>";
        body += "<label for=\"identifier\">" +
                html_escape(i18n::tr("reset.identifier_label")) + "</label>";
        body += "<input id=\"identifier\" name=\"identifier\" type=\"text\">";
        body += "<button type=\"submit\">" + html_escape(i18n::tr("reset.send_again")) +
                "</button>";
        return auth_page_response(
            simple_auth_page(i18n::trf("reset.page_title", display_site_id(site)), body),
            version, request_is_secure(request), true, csrf);
    }

    http::response<http::string_body> show_reset(const config::Site& site, std::string_view query,
                                                 unsigned version,
                                                 const http::request<http::string_body>& request) {
        const std::string token = form_or_query(query, "token").value_or(std::string{});
        const std::string csrf = csrf_token(request);
        if (token.empty()) {
            std::string body;
            body += "<div class=\"error\">" +
                    html_escape(i18n::tr("reset.invalid_link")) + "</div><p>" +
                    html_escape(i18n::tr("reset.request_new")) + "</p>";
            return auth_page_response(
                simple_auth_page(i18n::trf("reset.page_title", display_site_id(site)), body),
                version, request_is_secure(request), false);
        }
        std::string body;
        body += "<input type=\"hidden\" name=\"csrf\" value=\"" + html_escape(csrf) + "\">";
        body += "<input type=\"hidden\" name=\"token\" value=\"" + html_escape(token) + "\">";
        body += "<label for=\"password\">" + html_escape(i18n::tr("reset.new_password")) +
                "</label>";
        body += "<input id=\"password\" name=\"password\" type=\"password\" "
                "autocomplete=\"new-password\" required autofocus>";
        body += "<label for=\"confirm\">" + html_escape(i18n::tr("reset.confirm_password")) +
                "</label>";
        body += "<input id=\"confirm\" name=\"confirm\" type=\"password\" "
                "autocomplete=\"new-password\" required>";
        body += "<button type=\"submit\">" + html_escape(i18n::tr("reset.update_password")) +
                "</button>";
        return auth_page_response(
            simple_auth_page(i18n::trf("reset.page_title", display_site_id(site)), body),
            version, request_is_secure(request), true, csrf);
    }

    http::response<http::string_body> submit_reset(
        const config::Site& site, const http::request<http::string_body>& request,
        std::string_view query, const auth::RequestContext& context, unsigned version) {
        const Form form = parse_form(request.body());
        if (!csrf_valid(request, form)) {
            return csrf_failure(request, "/auth/login", version);
        }
        const std::string token =
            form_field(form, "token").value_or(form_or_query(query, "token").value_or(""));
        const std::string password = form_field(form, "password").value_or(std::string{});
        const std::string confirm = form_field(form, "confirm").value_or(std::string{});

        std::string message;
        std::string css_class;
        bool success = false;
        if (password != confirm) {
            css_class = "error";
            message = i18n::tr("reset.password_mismatch");
        } else {
            const auto result =
                service_->reset_password(site, token, password, context, now_ms());
            switch (result.status) {
                case auth::PasswordResetResult::Status::Ok:
                    css_class = "ok";
                    success = true;
                    message = i18n::tr("reset.password_updated");
                    break;
                case auth::PasswordResetResult::Status::TooShort:
                    css_class = "error";
                    message = i18n::tr("reset.too_short");
                    break;
                case auth::PasswordResetResult::Status::InvalidToken:
                case auth::PasswordResetResult::Status::Internal:
                    css_class = "error";
                    message = i18n::tr("reset.invalid_link");
                    break;
            }
        }

        std::string body;
        body += "<div class=\"" + css_class + "\">" + html_escape(message) + "</div>";
        if (!success) {
            const std::string csrf = csrf_token(request);
            body += "<input type=\"hidden\" name=\"csrf\" value=\"" + html_escape(csrf) + "\">";
            body += "<input type=\"hidden\" name=\"token\" value=\"" + html_escape(token) + "\">";
            body += "<label for=\"password\">" + html_escape(i18n::tr("reset.new_password")) +
                    "</label>";
            body += "<input id=\"password\" name=\"password\" type=\"password\" "
                    "autocomplete=\"new-password\">";
            body += "<label for=\"confirm\">" +
                    html_escape(i18n::tr("reset.confirm_password")) + "</label>";
            body += "<input id=\"confirm\" name=\"confirm\" type=\"password\" "
                    "autocomplete=\"new-password\">";
            body += "<button type=\"submit\">" +
                    html_escape(i18n::tr("reset.update_password")) + "</button>";
            return auth_page_response(
                simple_auth_page(i18n::trf("reset.page_title", display_site_id(site)), body),
                version, request_is_secure(request), true, csrf);
        }
        return auth_page_response(
            simple_auth_page(i18n::trf("reset.page_title", display_site_id(site)), body),
            version, request_is_secure(request), false);
    }

    http::response<http::string_body> submit_login(const config::Site& site,
                                                   const http::request<http::string_body>& request,
                                                   std::string_view /*query*/,
                                                   const auth::RequestContext& base_context,
                                                   unsigned version) {
        const Form form = parse_form(request.body());
        const std::string rd = safe_redirect(form_field(form, "rd").value_or("/"));
        if (!csrf_valid(request, form)) {
            return csrf_failure(request, "/auth/login?rd=" + url_encode(rd), version);
        }
        // csrf_valid() proved the cookie matches the form, so the cookie value
        // is the token to echo back on an error page.
        const std::string csrf = read_csrf_cookie(request, request_is_secure(request));

        auth::RequestContext context = base_context;
        context.remember = form_field(form, "remember").has_value();
        const std::string username = form_field(form, "username").value_or(std::string{});
        const std::string password = form_field(form, "password").value_or(std::string{});

        const auto result =
            service_->login_password(site, username, password, context, now_ms());

        const bool secure = request_is_secure(request);
        switch (result.status) {
            case auth::LoginStatus::Ok: {
                std::optional<std::int64_t> lifetime;
                if (context.remember) {
                    // Match the session row, which uses the per-site remember
                    // lifetime rather than the global default.
                    lifetime = static_cast<std::int64_t>(
                        std::chrono::duration_cast<std::chrono::seconds>(
                            service_->sessions().settings_for(site.id).remember_absolute)
                            .count());
                }
                // The password alone may not reach the target threshold. In
                // that case the user continues on the MFA page.
                const auto authz =
                    service_->authorize(site, result.session_id, rd, context, now_ms());
                const bool step_up_needed = authz.status == auth::AuthzStatus::LoginRequired &&
                                            !authz.session.id.empty() &&
                                            service_->mfa_for(site) != nullptr;
                auto response = redirect_response(
                    step_up_needed ? "/auth/mfa?rd=" + url_encode(rd) : rd, version);
                response.insert(http::field::set_cookie,
                                cookie_header(service_->cookie_name(site), result.session_id, "/",
                                              lifetime, secure, true,
                                              service_->cookie_domain(site)));
                add_ticket_cookie(site, result.session_id, response, secure);
                return response;
            }
            case auth::LoginStatus::RateLimited: {
                auto response = login_error(site, rd, csrf,
                                            i18n::tr("login.error.rate_limited"),
                                            http::status::too_many_requests, version, secure);
                const std::int64_t seconds =
                    service_->login_retry_after(site, context.ip, username, now_ms());
                response.set(http::field::retry_after,
                             std::to_string(seconds > 0 ? seconds : 1));
                return response;
            }
            case auth::LoginStatus::Disabled:
                return login_error(site, rd, csrf, i18n::tr("login.error.disabled"),
                                   http::status::forbidden, version, secure);
            case auth::LoginStatus::InvalidCredentials:
            case auth::LoginStatus::Internal:
                return login_error(site, rd, csrf, i18n::tr("login.error.invalid"),
                                   http::status::unauthorized, version, secure);
        }
        return make_response(http::status::internal_server_error, version, "internal error",
                             "text/plain; charset=utf-8");
    }

    static std::string step_up_error(auth::StepUpResult::Status status) {
        using Status = auth::StepUpResult::Status;
        switch (status) {
            case Status::Invalid:
                return i18n::tr("stepup.error.invalid");
            case Status::Replayed:
                return i18n::tr("stepup.error.replayed");
            case Status::RateLimited:
                return i18n::tr("common.too_many_attempts");
            case Status::NotConfigured:
                return i18n::tr("stepup.error.not_configured");
            case Status::Ok:
            case Status::NoSession:
            case Status::Internal:
                break;
        }
        return i18n::tr("stepup.error.internal");
    }

    // `db_user_id` is the users.id column ("u-alice"), which is what the
    // factor tables reference; sessions store the login name instead.
    // Issues (or refreshes) the nginx ticket cookie when the site uses
    // zero-subrequest enforcement.
    void add_ticket_cookie(const config::Site& site, std::string_view session_id,
                           http::response<http::string_body>& response, bool secure) {
        if (site.enforcement != config::Enforcement::Ticket) {
            return;
        }
        const auto value = service_->ticket_value(site, session_id, now_ms());
        if (!value.has_value()) {
            return;
        }
        const auto lifetime = static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(service_->config().ticket.ttl)
                .count());
        response.insert(http::field::set_cookie,
                        cookie_header(service_->ticket_cookie_name(site), *value, "/", lifetime,
                                      secure, true, service_->cookie_domain(site)));
    }

    void fill_mfa_state(const config::Site& site, const users::User& user,
                        MfaPageState* state) {
        state->totp_enabled = auth::Service::method_enabled(site, "totp");
        state->recovery_enabled = auth::Service::method_enabled(site, "recovery");
        state->email_otp_enabled = auth::Service::method_enabled(site, "email_otp");
        state->webauthn_enabled = auth::Service::method_enabled(site, "webauthn");
        if (state->email_otp_enabled) {
            state->email_masked = mask_email(user.email);
        }
        mfa::Manager* manager = service_->mfa_for(site);
        if (manager != nullptr) {
            state->totp_enrolled = manager->totp_enrolled(user.id);
            state->recovery_left = manager->recovery_codes_left(user.id);
        }
        if (state->webauthn_enabled) {
            state->webauthn_credentials =
                service_->webauthn_credentials(site, user).size();
        }
        state->oauth_providers = service_->oauth_factor_providers(site);
    }

    http::response<http::string_body> render_mfa(const MfaPageState& state, unsigned version,
                                                 bool secure) {
        auto response = make_response(http::status::ok, version, mfa_page(state),
                                      "text/html; charset=utf-8");
        set_csrf_cookie(response, state.csrf, secure);
        if (!state.webauthn_state_cookie.empty()) {
            response.insert(http::field::set_cookie,
                            cookie_header("sha_webauthn", state.webauthn_state_cookie, "/auth",
                                          600, secure, true));
        } else if (state.clear_webauthn_cookie) {
            response.insert(http::field::set_cookie,
                            cookie_header("sha_webauthn", "", "/auth", 0, secure, true));
        }
        std::string policy =
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'";
        if (!state.nonce.empty()) {
            policy += "; script-src 'nonce-" + state.nonce + "'";
        }
        response.set("Content-Security-Policy", policy);
        response.set("Permissions-Policy",
                     "publickey-credentials-get=(self), publickey-credentials-create=(self)");
        response.set("X-Frame-Options", "DENY");
        response.set("Referrer-Policy", "no-referrer");
        response.set(http::field::cache_control, "no-store");
        return response;
    }

    void fill_manage_state(const config::Site& site, const auth::AuthzResult& authz,
                           ManagePageState* state) {
        state->username = authz.user.username;
        state->score = authz.session.score;
        state->totp_enabled = auth::Service::method_enabled(site, "totp");
        state->recovery_enabled = auth::Service::method_enabled(site, "recovery");
        state->webauthn_enabled = auth::Service::method_enabled(site, "webauthn");
        mfa::Manager* manager = service_->mfa_for(site);
        if (manager != nullptr) {
            state->totp_enrolled = manager->totp_enrolled(authz.user.id);
            state->recovery_left = manager->recovery_codes_left(authz.user.id);
        }
        if (state->webauthn_enabled) {
            state->credentials = service_->webauthn_credentials(site, authz.user);
        }
        state->oauth_providers = service_->oauth_factor_providers(site);
        state->oauth_identities = service_->oauth_identities(site, authz.user);
    }

    http::response<http::string_body> render_manage(const ManagePageState& state,
                                                    unsigned version, bool secure) {
        auto response = make_response(http::status::ok, version, manage_page(state),
                                      "text/html; charset=utf-8");
        set_csrf_cookie(response, state.csrf, secure);
        if (!state.webauthn_state_cookie.empty()) {
            response.insert(http::field::set_cookie,
                            cookie_header("sha_webauthn", state.webauthn_state_cookie, "/auth",
                                          600, secure, true));
        } else if (state.clear_webauthn_cookie) {
            response.insert(http::field::set_cookie,
                            cookie_header("sha_webauthn", "", "/auth", 0, secure, true));
        }
        std::string policy =
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'";
        if (!state.nonce.empty()) {
            policy += "; script-src 'nonce-" + state.nonce + "'";
        }
        response.set("Content-Security-Policy", policy);
        response.set("Permissions-Policy",
                     "publickey-credentials-get=(self), publickey-credentials-create=(self)");
        response.set("X-Frame-Options", "DENY");
        response.set("Referrer-Policy", "no-referrer");
        response.set(http::field::cache_control, "no-store");
        return response;
    }

    http::response<http::string_body> show_manage(
        const config::Site& site, const http::request<http::string_body>& request,
        std::string_view query, const auth::RequestContext& context, unsigned version) {
        const std::string rd = safe_redirect(form_or_query(query, "rd").value_or("/"));
        const std::string cookie = session_cookie(site, request);
        if (cookie.empty()) {
            return redirect_response("/auth/login?rd=" + url_encode(rd), version);
        }
        const std::string csrf = csrf_token(request);

        const auto authz = service_->authorize(site, cookie, auth::Service::manage_path(site),
                                              context, now_ms());
        if (authz.status != auth::AuthzStatus::Allow) {
            if (authz.status == auth::AuthzStatus::Forbidden ||
                authz.status == auth::AuthzStatus::BadRequest) {
                return make_response(authz.status == auth::AuthzStatus::Forbidden
                                         ? http::status::forbidden
                                         : http::status::bad_request,
                                     version, "forbidden", "text/plain; charset=utf-8");
            }
            // A valid session below the threshold needs another factor first.
            if (!authz.session.id.empty()) {
                return redirect_response("/auth/mfa?rd=" +
                                             url_encode(auth::Service::manage_path(site)),
                                         version);
            }
            return redirect_response("/auth/login?rd=" + url_encode(rd), version);
        }

        ManagePageState state;
        state.site_id = display_site_id(site);
        state.rd = rd;
        state.csrf = csrf;
        state.nonce = crypto::random_token(16);
        fill_manage_state(site, authz, &state);
        return render_manage(state, version, request_is_secure(request));
    }

    http::response<http::string_body> submit_manage(
        const config::Site& site, const http::request<http::string_body>& request,
        const auth::RequestContext& base_context, unsigned version) {
        const Form form = parse_form(request.body());
        const std::string rd = safe_redirect(form_field(form, "rd").value_or("/"));
        if (!csrf_valid(request, form)) {
            return csrf_failure(request,
                                auth::Service::manage_path(site) + "?rd=" + url_encode(rd),
                                version);
        }

        const std::string csrf = read_csrf_cookie(request, request_is_secure(request));
        const std::string cookie = session_cookie(site, request);
        if (cookie.empty()) {
            return redirect_response("/auth/login?rd=" + url_encode(rd), version);
        }

        const auto before = service_->authorize(site, cookie, auth::Service::manage_path(site),
                                               base_context, now_ms());
        if (before.status != auth::AuthzStatus::Allow) {
            return redirect_response(
                before.session.id.empty()
                    ? "/auth/login?rd=" + url_encode(rd)
                    : "/auth/mfa?rd=" + url_encode(auth::Service::manage_path(site)),
                version);
        }

        const std::string action = form_field(form, "action").value_or(std::string{});
        const std::string password = form_field(form, "password").value_or(std::string{});
        ManagePageState state;
        state.site_id = display_site_id(site);
        state.rd = rd;
        state.csrf = csrf;
        state.nonce = crypto::random_token(16);

        const std::string webauthn_state =
            cookie_value(std::string_view(request[http::field::cookie].data(),
                                          request[http::field::cookie].size()),
                         "sha_webauthn")
                .value_or(std::string{});
        const std::string rp_id =
            request_rp_id(request, service_->config().server.public_url);
        const std::string origin =
            request_origin(request, service_->config().server.public_url);

        const auto now = now_ms();
        if (action == "change_password") {
            const std::string old_password = form_field(form, "old_password").value_or("");
            const std::string new_password = form_field(form, "new_password").value_or("");
            const std::string confirm = form_field(form, "confirm_password").value_or("");
            const bool logout_others = form_field(form, "logout_others").has_value();
            if (new_password != confirm) {
                state.error = i18n::tr("manage.error.password_mismatch");
            } else {
                const auto result = service_->change_password(site, cookie, old_password,
                                                             new_password, logout_others,
                                                             base_context, now);
                if (result.status == auth::PasswordChangeResult::Status::Ok) {
                    state.notice =
                        result.revoked_sessions == 0
                            ? i18n::tr("manage.notice.password_updated")
                            : i18n::trf("manage.notice.password_updated_revoked",
                                        result.revoked_sessions);
                } else if (result.status ==
                           auth::PasswordChangeResult::Status::InvalidOldPassword) {
                    state.error = i18n::tr("manage.error.old_password");
                } else if (result.status == auth::PasswordChangeResult::Status::TooShort) {
                    state.error = i18n::tr("manage.error.new_password_too_short");
                } else {
                    state.error = i18n::tr("manage.error.update_password_failed");
                }
            }
        } else if (action == "unbind_totp") {
            const auto result = service_->unbind_totp(site, cookie, password, base_context, now);
            if (result.status == auth::StepUpResult::Status::Ok) {
                state.notice = i18n::tr("manage.notice.totp_unbound");
            } else {
                state.error = result.status == auth::StepUpResult::Status::Invalid
                                  ? i18n::tr("manage.error.password_wrong")
                                  : i18n::tr("manage.error.unbind_totp_failed");
            }
        } else if (action == "new_recovery") {
            const auto result =
                service_->regenerate_recovery_codes(site, cookie, password, base_context, now);
            if (result.status == auth::RecoveryResult::Status::Ok) {
                state.new_codes = result.codes;
                state.notice = i18n::tr("manage.notice.recovery_regenerated");
            } else {
                state.error = result.status == auth::RecoveryResult::Status::InvalidPassword
                                  ? i18n::tr("manage.error.password_wrong")
                                  : i18n::tr("manage.error.regenerate_recovery_failed");
            }
        } else if (action == "oauth_unlink") {
            const auto result = service_->remove_oauth_identity(
                site, cookie, password, form_field(form, "identity_id").value_or(""),
                base_context, now);
            if (result.status == auth::StepUpResult::Status::Ok) {
                state.notice = i18n::tr("manage.notice.oauth_unlinked");
            } else if (result.status == auth::StepUpResult::Status::Invalid) {
                state.error = i18n::tr("manage.error.oauth_not_found");
            } else {
                state.error = i18n::tr("manage.error.unlink_oauth_failed");
            }
        } else if (action == "webauthn_begin_register") {
            const auto result = service_->begin_webauthn_registration(
                site, cookie, password, form_field(form, "label").value_or(""), rp_id, origin,
                base_context, now);
            if (result.status == auth::WebAuthnOptionsResult::Status::Ok) {
                state.webauthn_register_json = result.options_json;
                state.webauthn_state_cookie = result.state_cookie;
            } else if (result.status == auth::WebAuthnOptionsResult::Status::InvalidPassword) {
                state.error = i18n::tr("manage.error.password_wrong");
            } else if (result.status == auth::WebAuthnOptionsResult::Status::StepUpRequired) {
                state.error = i18n::tr("manage.error.step_up_required");
            } else if (result.status == auth::WebAuthnOptionsResult::Status::RateLimited) {
                state.error = i18n::tr("common.too_many_attempts");
            } else {
                state.error = i18n::tr("manage.error.webauthn_begin_failed");
            }
        } else if (action == "webauthn_register") {
            const auto result = service_->finish_webauthn_registration(
                site, cookie, webauthn_state,
                form_field(form, "credential").value_or(""), base_context, now);
            state.clear_webauthn_cookie = true;
            if (result.status == auth::StepUpResult::Status::Ok) {
                state.notice = i18n::tr("manage.notice.webauthn_bound");
            } else if (result.status == auth::StepUpResult::Status::RateLimited) {
                state.error = i18n::tr("common.too_many_attempts");
            } else {
                state.error = i18n::tr("manage.error.webauthn_bind_failed");
            }
        } else if (action == "webauthn_remove") {
            const auto result = service_->remove_webauthn_credential(
                site, cookie, password, form_field(form, "credential_id").value_or(""),
                base_context, now);
            if (result.status == auth::StepUpResult::Status::Ok) {
                state.notice = i18n::tr("manage.notice.webauthn_removed");
            } else if (result.status == auth::StepUpResult::Status::Invalid) {
                state.error = i18n::tr("manage.error.webauthn_not_found");
            } else {
                state.error = i18n::tr("manage.error.webauthn_remove_failed");
            }
        } else {
            state.error = i18n::tr("manage.error.unknown_action");
        }

        // Re-check the page threshold: unbinding a factor can lower the score.
        const auto after = service_->authorize(site, cookie, auth::Service::manage_path(site),
                                              base_context, now_ms());
        if (after.status != auth::AuthzStatus::Allow) {
            return redirect_response("/auth/mfa?rd=" +
                                         url_encode(auth::Service::manage_path(site)),
                                     version);
        }
        fill_manage_state(site, after, &state);
        if (!state.new_codes.empty()) {
            state.recovery_left = state.new_codes.size();
        }
        return render_manage(state, version, request_is_secure(request));
    }

    http::response<http::string_body> show_mfa(
        const config::Site& site, const http::request<http::string_body>& request,
        std::string_view query, const auth::RequestContext& context, unsigned version) {
        const std::string rd = safe_redirect(form_or_query(query, "rd").value_or("/"));
        const std::string cookie = session_cookie(site, request);

        const std::string csrf = csrf_token(request);
        const bool secure = request_is_secure(request);

        if (cookie.empty()) {
            return redirect_response("/auth/login?rd=" + url_encode(rd), version);
        }

        const auto now = now_ms();
        const auto authz = service_->authorize(site, cookie, rd, context, now);
        if (authz.status == auth::AuthzStatus::Allow) {
            return redirect_response(rd, version);
        }
        if (authz.status == auth::AuthzStatus::Forbidden ||
            authz.status == auth::AuthzStatus::BadRequest) {
            return make_response(authz.status == auth::AuthzStatus::Forbidden
                                     ? http::status::forbidden
                                     : http::status::bad_request,
                                 version, "forbidden", "text/plain; charset=utf-8");
        }
        if (authz.session.id.empty()) {
            return redirect_response("/auth/login?rd=" + url_encode(rd), version);
        }

        MfaPageState state;
        state.site_id = display_site_id(site);
        state.rd = rd;
        state.csrf = csrf;
        state.nonce = crypto::random_token(16);
        fill_mfa_state(site, authz.user, &state);
        return render_mfa(state, version, secure);
    }

    http::response<http::string_body> submit_mfa(
        const config::Site& site, const http::request<http::string_body>& request,
        const auth::RequestContext& base_context, unsigned version) {
        const Form form = parse_form(request.body());
        const std::string rd = safe_redirect(form_field(form, "rd").value_or("/"));
        if (!csrf_valid(request, form)) {
            return csrf_failure(request, "/auth/mfa?rd=" + url_encode(rd), version);
        }

        const std::string csrf = read_csrf_cookie(request, request_is_secure(request));
        const std::string cookie = session_cookie(site, request);
        if (cookie.empty()) {
            return redirect_response("/auth/login?rd=" + url_encode(rd), version);
        }

        const std::string action = form_field(form, "action").value_or(std::string{});
        const std::string code = form_field(form, "code").value_or(std::string{});
        const std::string password = form_field(form, "password").value_or(std::string{});
        const bool secure = request_is_secure(request);

        const auto now = now_ms();
        const auto authz = service_->authorize(site, cookie, rd, base_context, now);
        if (authz.session.id.empty()) {
            return redirect_response("/auth/login?rd=" + url_encode(rd), version);
        }

        MfaPageState state;
        state.site_id = display_site_id(site);
        state.rd = rd;
        state.csrf = csrf;
        state.nonce = crypto::random_token(16);
        const std::string webauthn_state =
            cookie_value(std::string_view(request[http::field::cookie].data(),
                                          request[http::field::cookie].size()),
                         "sha_webauthn")
                .value_or(std::string{});
        const std::string rp_id =
            request_rp_id(request, service_->config().server.public_url);
        const std::string origin =
            request_origin(request, service_->config().server.public_url);
        fill_mfa_state(site, authz.user, &state);

        // Returns true when the target path is satisfied now; the caller then
        // redirects instead of rendering the page again.
        const auto reaches_target = [&]() {
            return service_->authorize(site, cookie, rd, base_context, now_ms()).status ==
                   auth::AuthzStatus::Allow;
        };

        if (action == "totp") {
            const auto result = service_->step_up_totp(site, cookie, code, base_context, now);
            if (result.status != auth::StepUpResult::Status::Ok) {
                state.error = step_up_error(result.status);
            } else if (reaches_target()) {
                auto response = redirect_response(rd, version);
                add_ticket_cookie(site, cookie, response, secure);
                return response;
            } else {
                state.notice = i18n::tr("mfa.notice.step_up_higher");
            }
        } else if (action == "recovery") {
            const auto result = service_->step_up_recovery(site, cookie, code, base_context, now);
            if (result.status != auth::StepUpResult::Status::Ok) {
                state.error = step_up_error(result.status);
            } else if (reaches_target()) {
                auto response = redirect_response(rd, version);
                add_ticket_cookie(site, cookie, response, secure);
                return response;
            } else {
                state.notice = i18n::tr("mfa.notice.step_up_higher");
            }
        } else if (action == "email_otp_send") {
            const auto result = service_->send_email_otp(site, cookie, base_context, now);
            switch (result.status) {
                case auth::EmailOtpSendResult::Status::Ok:
                    state.notice = i18n::trf("mfa.notice.email_sent", state.email_masked);
                    break;
                case auth::EmailOtpSendResult::Status::Cooldown:
                    state.error = i18n::tr("mfa.error.email_cooldown");
                    break;
                case auth::EmailOtpSendResult::Status::RateLimited:
                    state.error = i18n::tr("mfa.error.email_rate_limited");
                    break;
                case auth::EmailOtpSendResult::Status::NoEmail:
                    state.error = i18n::tr("mfa.email.no_mailbox");
                    break;
                case auth::EmailOtpSendResult::Status::NotConfigured:
                    state.error = i18n::tr("mfa.error.email_not_configured");
                    break;
                case auth::EmailOtpSendResult::Status::NoSession:
                    return redirect_response("/auth/login?rd=" + url_encode(rd), version);
                case auth::EmailOtpSendResult::Status::Internal:
                    state.error = i18n::tr("mfa.error.email_send_failed");
                    break;
            }
        } else if (action == "email_otp") {
            const auto result = service_->step_up_email_otp(site, cookie, code, base_context, now);
            if (result.status != auth::StepUpResult::Status::Ok) {
                state.error = step_up_error(result.status);
            } else if (reaches_target()) {
                auto response = redirect_response(rd, version);
                add_ticket_cookie(site, cookie, response, secure);
                return response;
            } else {
                state.notice = i18n::tr("mfa.notice.step_up_higher");
            }
        } else if (action == "enroll_totp") {
            const auto result =
                service_->begin_totp_enrollment(site, cookie, password, base_context, now);
            if (result.status == auth::EnrollResult::Status::Ok) {
                state.pending_secret = result.enrollment.secret_base32;
                state.pending_uri = result.enrollment.uri;
            } else {
                state.error = result.status == auth::EnrollResult::Status::InvalidPassword
                                  ? i18n::tr("manage.error.password_wrong")
                              : result.status == auth::EnrollResult::Status::StepUpRequired
                                  ? i18n::tr("mfa.error.totp_rebind_step_up")
                              : result.status == auth::EnrollResult::Status::RateLimited
                                  ? i18n::tr("common.too_many_attempts")
                                  : i18n::tr("mfa.error.enroll_begin_failed");
            }
        } else if (action == "confirm_totp") {
            const auto result = service_->confirm_totp_enrollment(site, cookie, code,
                                                                 base_context, now);
            if (result.status != auth::StepUpResult::Status::Ok) {
                state.error = step_up_error(result.status);
            } else {
                fill_mfa_state(site, authz.user, &state);
                if (reaches_target()) {
                    auto response = redirect_response(rd, version);
                    add_ticket_cookie(site, cookie, response, secure);
                    return response;
                }
                state.notice = i18n::tr("mfa.notice.totp_bound");
            }
        } else if (action == "new_recovery") {
            const auto result =
                service_->regenerate_recovery_codes(site, cookie, password, base_context, now);
            if (result.status == auth::RecoveryResult::Status::Ok) {
                state.new_codes = result.codes;
                state.recovery_left = result.codes.size();
                state.notice = i18n::tr("manage.notice.recovery_regenerated");
            } else {
                state.error = result.status == auth::RecoveryResult::Status::InvalidPassword
                                  ? i18n::tr("manage.error.password_wrong")
                              : result.status == auth::RecoveryResult::Status::RateLimited
                                  ? i18n::tr("common.too_many_attempts")
                                  : i18n::tr("manage.error.regenerate_recovery_failed");
            }
        } else if (action == "webauthn_begin_register") {
            const auto result = service_->begin_webauthn_registration(
                site, cookie, password, form_field(form, "label").value_or(""), rp_id, origin,
                base_context, now);
            if (result.status == auth::WebAuthnOptionsResult::Status::Ok) {
                state.webauthn_register_json = result.options_json;
                state.webauthn_state_cookie = result.state_cookie;
            } else if (result.status == auth::WebAuthnOptionsResult::Status::InvalidPassword) {
                state.error = i18n::tr("manage.error.password_wrong");
            } else if (result.status == auth::WebAuthnOptionsResult::Status::StepUpRequired) {
                state.error = i18n::tr("manage.error.step_up_required");
            } else if (result.status == auth::WebAuthnOptionsResult::Status::RateLimited) {
                state.error = i18n::tr("common.too_many_attempts");
            } else if (result.status == auth::WebAuthnOptionsResult::Status::NoSession) {
                return redirect_response("/auth/login?rd=" + url_encode(rd), version);
            } else {
                state.error = i18n::tr("manage.error.webauthn_begin_failed");
            }
        } else if (action == "webauthn_register") {
            const auto result = service_->finish_webauthn_registration(
                site, cookie, webauthn_state,
                form_field(form, "credential").value_or(""), base_context, now);
            state.clear_webauthn_cookie = true;
            if (result.status == auth::StepUpResult::Status::Ok) {
                fill_mfa_state(site, authz.user, &state);
                if (reaches_target()) {
                    auto response = redirect_response(rd, version);
                    add_ticket_cookie(site, cookie, response, secure);
                    return response;
                }
                state.notice = i18n::tr("manage.notice.webauthn_bound");
            } else if (result.status == auth::StepUpResult::Status::RateLimited) {
                state.error = i18n::tr("common.too_many_attempts");
            } else if (result.status == auth::StepUpResult::Status::NoSession) {
                return redirect_response("/auth/login?rd=" + url_encode(rd), version);
            } else {
                state.error = i18n::tr("manage.error.webauthn_bind_failed");
            }
        } else if (action == "webauthn_begin_assert") {
            const auto result =
                service_->begin_webauthn_assertion(site, cookie, rp_id, origin, base_context, now);
            if (result.status == auth::WebAuthnOptionsResult::Status::Ok) {
                state.webauthn_assert_json = result.options_json;
                state.webauthn_state_cookie = result.state_cookie;
            } else if (result.status ==
                       auth::WebAuthnOptionsResult::Status::NoCredentials) {
                state.error = i18n::tr("mfa.error.webauthn_no_credentials");
            } else if (result.status == auth::WebAuthnOptionsResult::Status::RateLimited) {
                state.error = i18n::tr("common.too_many_attempts");
            } else {
                state.error = i18n::tr("mfa.error.webauthn_begin_assert_failed");
            }
        } else if (action == "webauthn_assert") {
            const auto result = service_->finish_webauthn_assertion(
                site, cookie, webauthn_state,
                form_field(form, "credential").value_or(""), base_context, now);
            state.clear_webauthn_cookie = true;
            if (result.status == auth::StepUpResult::Status::Ok) {
                fill_mfa_state(site, authz.user, &state);
                if (reaches_target()) {
                    auto response = redirect_response(rd, version);
                    add_ticket_cookie(site, cookie, response, secure);
                    return response;
                }
                state.notice = i18n::tr("mfa.notice.step_up_higher");
            } else if (result.status == auth::StepUpResult::Status::RateLimited) {
                state.error = i18n::tr("common.too_many_attempts");
            } else if (result.status == auth::StepUpResult::Status::NoSession) {
                return redirect_response("/auth/login?rd=" + url_encode(rd), version);
            } else {
                state.error = i18n::tr("mfa.error.webauthn_assert_failed");
            }
        } else {
            state.error = i18n::tr("manage.error.unknown_action");
        }

        if (action == "totp" || action == "recovery" || action == "webauthn_register" ||
            action == "webauthn_assert") {
            fill_mfa_state(site, authz.user, &state);
        }
        return render_mfa(state, version, secure);
    }

    http::response<http::string_body> check(const config::Site& site,
                                            const http::request<http::string_body>& request,
                                            const auth::RequestContext& context,
                                            unsigned version) {
        std::string original = std::string(request.target());
        if (service_->config().server.trust_forwarded_headers) {
            const std::string forwarded = std::string(request["X-Original-URI"]);
            if (valid_original_uri(forwarded)) {
                original = forwarded;
            }
        }

        const std::string cookie = session_cookie(site, request);
        if (!cookie.empty()) {
            const auto result = service_->authorize(site, cookie, original, context, now_ms());
            switch (result.status) {
                case auth::AuthzStatus::Allow: {
                    auto response = make_response(http::status::ok, version, "", "text/plain");
                    for (const auto& [name, value] :
                         service_->identity_headers(site, result.user, result.session.score)) {
                        response.set(name, value);
                    }
                    request_user_ = result.user.username_lower.empty() ? result.session.user_id
                                                                       : result.user.username_lower;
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
                        service_->authorize_basic(site, decoded.substr(0, colon),
                                                 decoded.substr(colon + 1), original, context,
                                                 now_ms());
                    switch (result.status) {
                        case auth::AuthzStatus::Allow: {
                            auto response =
                                make_response(http::status::ok, version, "", "text/plain");
                            for (const auto& [name, value] : service_->identity_headers(
                                     site, result.user, 0)) {
                                response.set(name, value);
                            }
                            request_user_ = result.user.username_lower;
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

    http::response<http::string_body> start_external_login(
        const config::Site* site, std::string_view query, unsigned version,
        const http::request<http::string_body>& request) {
        if (site == nullptr ||
            (site->mode != config::SiteMode::ExternalOAuth &&
             site->mode != config::SiteMode::Mixed)) {
            return make_response(http::status::not_found, version, "unknown site",
                                 "text/plain; charset=utf-8");
        }
        const std::string rd = safe_redirect(form_or_query(query, "rd").value_or("/"));
        std::string provider;
        std::string session;
        if (site->mode == config::SiteMode::Mixed) {
            provider = form_or_query(query, "provider").value_or("");
            session = session_cookie(*site, request);
            if (session.empty()) {
                return redirect_response("/auth/login?rd=" + url_encode(rd), version);
            }
        }
        const auto result = service_->begin_external_login(*site, provider, session, rd, now_ms());
        if (result.status != auth::OAuthStartResult::Status::Ok) {
            return make_response(http::status::bad_gateway, version,
                                 "cannot start external login", "text/plain; charset=utf-8");
        }
        auto response = redirect_response(result.url, version);
        response.set(http::field::set_cookie,
                     cookie_header("sha_oauth", result.state_cookie, "/auth", 600,
                                   request_is_secure(request), true));
        response.set("Cache-Control", "no-store");
        response.set("Referrer-Policy", "no-referrer");
        return response;
    }

    http::response<http::string_body> finish_external_login(
        std::string_view query, const auth::RequestContext& context, unsigned version,
        const http::request<http::string_body>& request) {
        const bool secure = request_is_secure(request);
        std::string state_cookie;
        const auto header = request[http::field::cookie];
        if (!header.empty()) {
            state_cookie = cookie_value(std::string_view(header.data(), header.size()),
                                        "sha_oauth")
                               .value_or(std::string{});
        }

        const auto clear_state = [&](http::response<http::string_body> response) {
            response.insert(http::field::set_cookie,
                            cookie_header("sha_oauth", "", "/auth", 0, secure, true));
            response.set("Cache-Control", "no-store");
            return response;
        };

        const std::string provider_error = form_or_query(query, "error").value_or("");
        if (!provider_error.empty()) {
            return clear_state(make_response(http::status::forbidden, version,
                                             "external login was not completed",
                                             "text/plain; charset=utf-8"));
        }

        const std::string code = form_or_query(query, "code").value_or("");
        const std::string state = form_or_query(query, "state").value_or("");

        // A mixed-site factor needs the session cookie of the site named by the
        // sealed state. The callback host may be the shared public URL, so the
        // state is the only reliable site hint here.
        std::string existing_session;
        const std::string state_site = service_->external_state_site(state_cookie);
        if (!state_site.empty()) {
            for (const config::Site& candidate : service_->config().sites) {
                if (candidate.id == state_site) {
                    existing_session = session_cookie(candidate, request);
                    break;
                }
            }
        }

        auto result = service_->complete_external_login(code, state, state_cookie,
                                                        existing_session, context, now_ms());

        if (result.status != auth::ExternalLoginResult::Status::Ok) {
            http::status status = http::status::bad_request;
            if (result.status == auth::ExternalLoginResult::Status::Rejected) {
                status = http::status::forbidden;
            } else if (result.status == auth::ExternalLoginResult::Status::RateLimited) {
                status = http::status::too_many_requests;
            } else if (result.status == auth::ExternalLoginResult::Status::Internal) {
                status = http::status::bad_gateway;
            } else if (result.status == auth::ExternalLoginResult::Status::NoSession) {
                return clear_state(redirect_response("/auth/login", version));
            }
            return clear_state(make_response(status, version, "external login failed",
                                             "text/plain; charset=utf-8"));
        }

        const config::Site* site = nullptr;
        for (const config::Site& candidate : service_->config().sites) {
            if (candidate.id == result.site_id) {
                site = &candidate;
                break;
            }
        }
        if (site == nullptr) {
            return clear_state(make_response(http::status::internal_server_error, version,
                                             "external login failed",
                                             "text/plain; charset=utf-8"));
        }

        auto response = redirect_response(result.redirect, version);
        if (!result.added_factor) {
            response.insert(http::field::set_cookie,
                            cookie_header(result.cookie_name, result.session_id, "/",
                                          std::nullopt, secure, true,
                                          service_->cookie_domain(*site)));
        }
        add_ticket_cookie(*site, result.session_id, response, secure);
        return clear_state(response);
    }

    http::response<http::string_body> logout_page(const config::Site* site,
                                                  const http::request<http::string_body>& request,
                                                  std::string_view query, unsigned version) {
        const std::string rd = safe_redirect(form_or_query(query, "rd").value_or("/"));
        const bool secure = request_is_secure(request);
        const std::string csrf = csrf_token(request);
        std::string body;
        body += "<input type=\"hidden\" name=\"csrf\" value=\"" + html_escape(csrf) + "\">";
        body += "<input type=\"hidden\" name=\"rd\" value=\"" + html_escape(rd) + "\">";
        const std::string site_name =
            site != nullptr ? display_site_id(*site) : std::string("this site");
        body += "<p>" + html_escape(i18n::trf("logout.confirm", site_name)) + "</p>";
        if (site != nullptr && site->enforcement == config::Enforcement::Ticket) {
            body += "<p class=\"hint\">" +
                    html_escape(i18n::tr("logout.ticket_hint")) + "</p>";
        }
        body += "<button type=\"submit\">" + html_escape(i18n::tr("common.logout")) +
                "</button>";
        std::string page = simple_auth_page(i18n::tr("logout.page_title"), body);
        // The confirmation page is a form that posts back to the same path.
        // Re-set the cookie: a session cookie can outlive the CSRF cookie, and
        // without a matching cookie the POST would be rejected.
        auto response = auth_page_response(std::move(page), version, secure, true, csrf);
        return response;
    }

    http::response<http::string_body> logout(const config::Site* site,
                                             const http::request<http::string_body>& request,
                                             const auth::RequestContext& /*context*/,
                                             unsigned version) {
        const Form form = parse_form(request.body());
        if (!csrf_valid(request, form)) {
            const std::string rd = safe_redirect(form_field(form, "rd").value_or("/"));
            return csrf_failure(request, "/auth/logout?rd=" + url_encode(rd), version);
        }
        const std::string rd = safe_redirect(form_field(form, "rd").value_or("/"));
        if (site != nullptr) {
            const std::string cookie = session_cookie(*site, request);
            if (!cookie.empty()) {
                service_->logout(cookie);
            }
            const bool secure = request_is_secure(request);
            auto response = see_other(rd, version);
            response.set(http::field::set_cookie,
                         cookie_header(service_->cookie_name(*site), "", "/", 0, secure, true,
                                       service_->cookie_domain(*site)));
            if (site->enforcement == config::Enforcement::Ticket) {
                response.insert(
                    http::field::set_cookie,
                    cookie_header(service_->ticket_cookie_name(*site), "", "/", 0, secure, true,
                                  service_->cookie_domain(*site)));
            }
            return response;
        }
        return see_other("/", version);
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
    runtime::Manager& manager_;
    std::shared_ptr<auth::Service> service_;
    std::string default_site_;
    beast::flat_buffer buffer_;
    std::optional<http::request_parser<http::string_body>> parser_;
    http::request<http::string_body> request_;
    http::response<http::string_body> response_;

    // Per-request access-log state, cleared at the start of every read.
    std::int64_t request_started_ = 0;
    std::string request_id_;
    std::string request_site_;
    std::string request_ns_;
    std::string request_user_;
    std::string request_path_;
    std::string request_ip_;
};

}  // namespace

std::string site_listen(const config::Config& config, const config::Site& site) {
    return site.listen.value_or(config.server.listen);
}

class Server::Impl {
   public:
    explicit Impl(runtime::Manager& manager) : manager_(manager) { bind_listeners(); }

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
        // Listener addresses are fixed for the lifetime of the process; a
        // reload only replaces the service behind them.
        const auto service = manager_.service();
        const config::Config& config = service->config();
        std::map<std::string, std::vector<std::string>> sites_for_listen;
        sites_for_listen[config.server.listen];

        for (const config::Site& site : config.sites) {
            sites_for_listen[site_listen(config, site)].push_back(site.id);
        }

        for (const auto& [listen, sites] : sites_for_listen) {
            auto listener = std::make_shared<Listener>();
            listener->listen = listen;
            // Only a socket that a site explicitly asked for identifies that
            // site on its own; the shared global socket always uses the Host
            // header or X-Auth-Site.
            const bool dedicated = listen != config.server.listen;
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
                        std::move(socket), manager_, listener->site)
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
                    std::make_shared<HttpSession<tcp::socket>>(std::move(socket), manager_,
                                                                listener->site)
                        ->start();
                }
                if (listener->tcp_acceptor->is_open()) {
                    accept_tcp(listener);
                }
            });
    }

    runtime::Manager& manager_;
    net::io_context ioc_{1};
    std::vector<std::shared_ptr<Listener>> listeners_;
    std::vector<std::string> bound_;
};

Server::Server(runtime::Manager& manager) : manager_(manager) {
    impl_ = std::make_unique<Impl>(manager_);
}

Server::~Server() = default;

void Server::run() { impl_->run(); }
void Server::stop() { impl_->stop(); }

const std::vector<std::string>& Server::bound() const { return impl_->bound(); }

}  // namespace sha::server
