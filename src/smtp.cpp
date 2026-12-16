// SPDX-License-Identifier: GPL-3.0-or-later
#include "smtp.hpp"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <istream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/host_name_verification.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include "crypto.hpp"

namespace sha::smtp {
namespace {

namespace net = boost::asio;
using tcp = net::ip::tcp;

std::string base64_encode(std::string_view data) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        const unsigned int chunk = (static_cast<unsigned char>(data[i]) << 16) |
                                   (static_cast<unsigned char>(data[i + 1]) << 8) |
                                   static_cast<unsigned char>(data[i + 2]);
        out.push_back(kAlphabet[(chunk >> 18) & 0x3f]);
        out.push_back(kAlphabet[(chunk >> 12) & 0x3f]);
        out.push_back(kAlphabet[(chunk >> 6) & 0x3f]);
        out.push_back(kAlphabet[chunk & 0x3f]);
        i += 3;
    }
    if (i < data.size()) {
        unsigned int chunk = static_cast<unsigned char>(data[i]) << 16;
        if (i + 1 < data.size()) {
            chunk |= static_cast<unsigned char>(data[i + 1]) << 8;
        }
        out.push_back(kAlphabet[(chunk >> 18) & 0x3f]);
        out.push_back(kAlphabet[(chunk >> 12) & 0x3f]);
        out.push_back(i + 1 < data.size() ? kAlphabet[(chunk >> 6) & 0x3f] : '=');
        out.push_back('=');
    }
    return out;
}

std::string wrap(std::string_view text, std::size_t width) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); i += width) {
        if (!out.empty()) {
            out.push_back('\n');
        }
        out.append(text.substr(i, width));
    }
    return out;
}

// Addresses and subjects must never break the header block. The check is
// deliberately stricter than RFC 5322.
void reject_control(std::string_view value, std::string_view what) {
    for (const char raw : value) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c == '\r' || c == '\n' || c == '\0' || c == 0x7f) {
            throw std::runtime_error("smtp " + std::string(what) +
                                     " contains a control character");
        }
    }
}

void validate_address(std::string_view address, std::string_view what) {
    reject_control(address, what);
    if (address.size() < 3 || address.size() > 254 || address.find('@') == std::string_view::npos ||
        address.find(' ') != std::string_view::npos ||
        address.find('<') != std::string_view::npos ||
        address.find('>') != std::string_view::npos) {
        throw std::runtime_error("smtp " + std::string(what) + " is not a bare e-mail address");
    }
}

std::string env_credential(const config::Smtp& settings) {
    std::string credentials;
    if (settings.username_env.empty() && settings.password_env.empty()) {
        return credentials;
    }
    if (settings.username_env.empty() || settings.password_env.empty()) {
        throw std::runtime_error("smtp.username_env and smtp.password_env must be set together");
    }
    const char* user = std::getenv(settings.username_env.c_str());
    const char* password = std::getenv(settings.password_env.c_str());
    if (user == nullptr || *user == '\0') {
        throw std::runtime_error("smtp environment variable " + settings.username_env +
                                 " is not set");
    }
    if (password == nullptr) {
        throw std::runtime_error("smtp environment variable " + settings.password_env +
                                 " is not set");
    }
    credentials.reserve(std::strlen(user) + std::strlen(password) + 2);
    credentials.push_back('\0');
    credentials += user;
    credentials.push_back('\0');
    credentials += password;
    return credentials;
}

void set_io_timeout(tcp::socket& socket, std::chrono::seconds timeout) {
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(timeout.count());
    ::setsockopt(socket.native_handle(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(socket.native_handle(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

template <typename Stream>
void write_line(Stream& stream, std::string_view line) {
    std::string data(line);
    data += "\r\n";
    boost::asio::write(stream, boost::asio::buffer(data));
}

struct Reply {
    int code = 0;
    std::string text;
};

template <typename Stream>
Reply read_reply(Stream& stream) {
    boost::asio::streambuf buffer;
    Reply reply;
    for (;;) {
        boost::asio::read_until(stream, buffer, "\r\n");
        std::istream input(&buffer);
        std::string line;
        std::getline(input, line);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.size() < 3 || !std::isdigit(static_cast<unsigned char>(line[0])) ||
            !std::isdigit(static_cast<unsigned char>(line[1])) ||
            !std::isdigit(static_cast<unsigned char>(line[2]))) {
            throw std::runtime_error("smtp server sent an invalid reply: " + line);
        }
        if (reply.code == 0) {
            reply.code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
            reply.text = line;
        } else {
            reply.text += "\n" + line;
        }
        // "250-..." continues, "250 ..." ends the reply.
        if (line.size() == 3 || line[3] != '-') {
            return reply;
        }
    }
}

template <typename Stream>
void expect(Stream& stream, int wanted, std::string_view step) {
    const Reply reply = read_reply(stream);
    if (reply.code != wanted) {
        throw std::runtime_error("smtp " + std::string(step) + " failed: " + reply.text);
    }
}

template <typename Stream>
std::string introduce(Stream& stream, bool greeting) {
    if (greeting) {
        expect(stream, 220, "greeting");
    }
    write_line(stream, "EHLO smart-http-auth");
    const Reply reply = read_reply(stream);
    if (reply.code != 250) {
        throw std::runtime_error("smtp EHLO failed: " + reply.text);
    }
    return reply.text;
}

template <typename Stream>
void authenticate(Stream& stream, std::string_view capabilities, const std::string& credentials) {
    if (credentials.empty()) {
        return;
    }
    if (capabilities.find("AUTH") == std::string_view::npos) {
        throw std::runtime_error("smtp server does not advertise AUTH");
    }
    write_line(stream, "AUTH PLAIN " + base64_encode(credentials));
    const Reply reply = read_reply(stream);
    if (reply.code == 235) {
        return;
    }
    if (capabilities.find("LOGIN") == std::string_view::npos) {
        throw std::runtime_error("smtp authentication failed: " + reply.text);
    }
    // Some relays only offer LOGIN; the credentials are split in that case.
    const auto first_nul = credentials.find('\0');
    const auto second_nul = credentials.find('\0', first_nul + 1);
    const std::string_view user(credentials.data() + first_nul + 1,
                                second_nul - first_nul - 1);
    const std::string_view password(credentials.data() + second_nul + 1);
    write_line(stream, "AUTH LOGIN");
    expect(stream, 334, "AUTH LOGIN");
    write_line(stream, base64_encode(user));
    expect(stream, 334, "AUTH LOGIN user");
    write_line(stream, base64_encode(password));
    expect(stream, 235, "AUTH LOGIN password");
}

std::string build_message(const config::Smtp& settings, const Message& message) {
    char date[64] = {};
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    std::strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S +0000", &utc);

    std::string mail;
    mail += "From: <" + settings.from + ">\n";
    mail += "To: <" + message.to + ">\n";
    mail += "Subject: =?UTF-8?B?" + base64_encode(message.subject) + "?=\n";
    mail += "Date: " + std::string(date) + "\n";
    mail += "Message-ID: <" + crypto::random_token(16) + "@smart-http-auth>\n";
    mail += "MIME-Version: 1.0\n";
    mail += "Content-Type: text/plain; charset=utf-8\n";
    mail += "Content-Transfer-Encoding: base64\n";
    mail += "\n";
    mail += wrap(base64_encode(message.body), 76);
    // The wire form uses CRLF; convert while keeping the base64 text intact.
    std::string wire;
    wire.reserve(mail.size() + 32);
    for (const char c : mail) {
        if (c == '\n') {
            wire += "\r\n";
        } else {
            wire.push_back(c);
        }
    }
    // The terminator needs a line of its own.
    wire += "\r\n";
    return wire;
}

template <typename Stream>
void deliver(Stream& stream, const config::Smtp& settings, const Message& message) {
    write_line(stream, "MAIL FROM:<" + settings.from + ">");
    expect(stream, 250, "MAIL FROM");
    write_line(stream, "RCPT TO:<" + message.to + ">");
    {
        const Reply reply = read_reply(stream);
        if (reply.code != 250 && reply.code != 251) {
            throw std::runtime_error("smtp RCPT TO failed: " + reply.text);
        }
    }
    write_line(stream, "DATA");
    expect(stream, 354, "DATA");
    boost::asio::write(stream, boost::asio::buffer(build_message(settings, message)));
    write_line(stream, ".");
    expect(stream, 250, "message");
}

template <typename Stream>
void quit(Stream& stream) {
    try {
        write_line(stream, "QUIT");
        read_reply(stream);
    } catch (const std::exception&) {
        // The message was already accepted; a failed QUIT is not an error.
    }
}

}  // namespace

void send(const config::Smtp& settings, const Message& message,
          std::chrono::seconds timeout) {
    validate_address(settings.from, "from");
    validate_address(message.to, "to");
    reject_control(message.subject, "subject");
    if (settings.host.empty()) {
        throw std::runtime_error("smtp.host is not configured");
    }
    if (settings.port < 1 || settings.port > 65535) {
        throw std::runtime_error("smtp.port is invalid");
    }
    const std::string credentials = env_credential(settings);

    net::io_context ioc;
    tcp::resolver resolver(ioc);
    const std::string port = std::to_string(settings.port);
    const auto endpoints = resolver.resolve(settings.host, port);

    tcp::socket socket(ioc);
    bool connected = false;
    boost::system::error_code connect_error;
    net::async_connect(socket, endpoints,
                       [&](const boost::system::error_code& error, const tcp::endpoint&) {
                           if (!error) {
                               connected = true;
                           } else {
                               connect_error = error;
                           }
                       });
    ioc.run_for(timeout);
    if (!connected) {
        socket.close();
        const std::string reason =
            connect_error ? connect_error.message() : std::string("timed out");
        throw std::runtime_error("smtp connect to " + settings.host + ":" + port + " failed: " +
                                 reason);
    }
    set_io_timeout(socket, timeout);

    if (!settings.starttls) {
        const std::string capabilities = introduce(socket, true);
        authenticate(socket, capabilities, credentials);
        deliver(socket, settings, message);
        quit(socket);
        boost::system::error_code ignored;
        socket.shutdown(tcp::socket::shutdown_both, ignored);
        return;
    }

    const std::string capabilities = introduce(socket, true);
    if (capabilities.find("STARTTLS") == std::string::npos) {
        throw std::runtime_error("smtp server does not advertise STARTTLS");
    }
    write_line(socket, "STARTTLS");
    expect(socket, 220, "STARTTLS");

    net::ssl::context context(net::ssl::context::tls_client);
    context.set_default_verify_paths();
    context.set_verify_mode(net::ssl::verify_peer);
    net::ssl::stream<tcp::socket> secure(std::move(socket), context);
    if (SSL_set_tlsext_host_name(secure.native_handle(), settings.host.c_str()) != 1) {
        throw std::runtime_error("cannot set the SMTP TLS server name");
    }
    secure.set_verify_callback(net::ssl::host_name_verification(settings.host));
    secure.handshake(net::ssl::stream_base::client);

    const std::string tls_capabilities = introduce(secure, false);
    authenticate(secure, tls_capabilities, credentials);
    deliver(secure, settings, message);
    quit(secure);

    boost::system::error_code ignored;
    secure.shutdown(ignored);
}

}  // namespace sha::smtp
