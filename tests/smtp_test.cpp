// SPDX-License-Identifier: GPL-3.0-or-later
#include "smtp.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

namespace {

int failures = 0;

void check(bool condition, const char* message, const std::string& detail = {}) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s", message);
        if (!detail.empty()) {
            std::fprintf(stderr, " (%s)", detail.c_str());
        }
        std::fputc('\n', stderr);
        ++failures;
    }
}

std::string base64_encode(std::string_view data) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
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

// A one-shot SMTP server on loopback. It advertises AUTH but never STARTTLS,
// which is enough to exercise the plaintext path and the TLS guard.
class FakeSmtpServer {
   public:
    FakeSmtpServer() {
        listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listener_ < 0) {
            throw std::runtime_error("socket() failed");
        }
        const int enable = 1;
        ::setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (::bind(listener_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
            throw std::runtime_error("bind() failed");
        }
        socklen_t length = sizeof(address);
        ::getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length);
        port_ = ntohs(address.sin_port);
        if (::listen(listener_, 1) != 0) {
            throw std::runtime_error("listen() failed");
        }
        thread_ = std::thread([this] { serve(); });
    }

    ~FakeSmtpServer() {
        ::shutdown(listener_, SHUT_RDWR);
        ::close(listener_);
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    int port() const { return port_; }

    // Waits for the client to disconnect and returns everything it sent.
    const std::string& finish() {
        if (thread_.joinable()) {
            thread_.join();
        }
        return received_;
    }

   private:
    static void send_line(int socket, const std::string& line) {
        const std::string data = line + "\r\n";
        std::size_t sent = 0;
        while (sent < data.size()) {
            const ssize_t written =
                ::send(socket, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
            if (written <= 0) {
                return;
            }
            sent += static_cast<std::size_t>(written);
        }
    }

    static bool read_line(int socket, std::string& buffer, std::string* line) {
        for (;;) {
            const std::size_t end = buffer.find("\r\n");
            if (end != std::string::npos) {
                *line = buffer.substr(0, end);
                buffer.erase(0, end + 2);
                return true;
            }
            char chunk[512];
            const ssize_t count = ::recv(socket, chunk, sizeof(chunk), 0);
            if (count <= 0) {
                return false;
            }
            buffer.append(chunk, static_cast<std::size_t>(count));
        }
    }

    void serve() {
        const int client = ::accept(listener_, nullptr, nullptr);
        if (client < 0) {
            return;
        }
        send_line(client, "220 fake ESMTP ready");
        std::string buffer;
        bool in_data = false;
        for (;;) {
            std::string line;
            if (!read_line(client, buffer, &line)) {
                break;
            }
            if (in_data) {
                // The blank line between headers and body is part of the data.
                received_ += line;
                received_ += '\n';
                if (line == ".") {
                    in_data = false;
                    send_line(client, "250 2.0.0 queued");
                }
                continue;
            }
            received_ += line;
            received_ += '\n';
            if (line.rfind("EHLO", 0) == 0) {
                send_line(client, "250-fake");
                send_line(client, "250-AUTH PLAIN LOGIN");
                send_line(client, "250 OK");
            } else if (line.rfind("AUTH PLAIN", 0) == 0) {
                send_line(client, "235 2.7.0 authenticated");
            } else if (line == "DATA") {
                send_line(client, "354 end the data with a line containing .");
                in_data = true;
            } else if (line.rfind("QUIT", 0) == 0) {
                send_line(client, "221 bye");
                break;
            } else {
                send_line(client, "250 ok");
            }
        }
        ::close(client);
    }

    int listener_ = -1;
    int port_ = 0;
    std::string received_;
    std::thread thread_;
};

void test_delivery() {
    FakeSmtpServer server;
    sha::config::Smtp settings;
    settings.host = "127.0.0.1";
    settings.port = server.port();
    settings.from = "noreply@example.com";
    settings.starttls = false;

    sha::smtp::Message message;
    message.to = "alice@example.com";
    message.subject = "登录验证码 - portal";
    message.body = "你的验证码是 123456，10 分钟内有效。\n";

    try {
        sha::smtp::send(settings, message);
        check(true, "plain message accepted");
    } catch (const std::exception& error) {
        check(false, "plain message accepted", error.what());
    }

    const std::string& received = server.finish();
    check(received.find("EHLO smart-http-auth\n") != std::string::npos, "EHLO sent");
    check(received.find("MAIL FROM:<noreply@example.com>\n") != std::string::npos,
          "envelope sender");
    check(received.find("RCPT TO:<alice@example.com>\n") != std::string::npos, "envelope recipient");
    check(received.find("From: <noreply@example.com>\n") != std::string::npos, "From header");
    check(received.find("To: <alice@example.com>\n") != std::string::npos, "To header");
    check(received.find("Subject: =?UTF-8?B?" + base64_encode(message.subject) + "?=\n") !=
              std::string::npos,
          "encoded subject");
    check(received.find(wrap(base64_encode(message.body), 76)) != std::string::npos,
          "base64 body");
    check(received.find("Content-Type: text/plain; charset=utf-8\n") != std::string::npos,
          "text content type");
}

void test_auth_plain() {
    ::setenv("SHA_TEST_SMTP_USER", "relay-user", 1);
    ::setenv("SHA_TEST_SMTP_PASS", "s3cret", 1);

    FakeSmtpServer server;
    sha::config::Smtp settings;
    settings.host = "127.0.0.1";
    settings.port = server.port();
    settings.from = "noreply@example.com";
    settings.starttls = false;
    settings.username_env = "SHA_TEST_SMTP_USER";
    settings.password_env = "SHA_TEST_SMTP_PASS";

    sha::smtp::Message message;
    message.to = "alice@example.com";
    message.subject = "test";
    message.body = "body\n";

    try {
        sha::smtp::send(settings, message);
        check(true, "authenticated message accepted");
    } catch (const std::exception& error) {
        check(false, "authenticated message accepted", error.what());
    }

    std::string credentials;
    credentials.push_back('\0');
    credentials += "relay-user";
    credentials.push_back('\0');
    credentials += "s3cret";
    const std::string& received = server.finish();
    check(received.find("AUTH PLAIN " + base64_encode(credentials) + "\n") != std::string::npos,
          "AUTH PLAIN credentials");
}

void test_starttls_required() {
    FakeSmtpServer server;
    sha::config::Smtp settings;
    settings.host = "127.0.0.1";
    settings.port = server.port();
    settings.from = "noreply@example.com";
    settings.starttls = true;

    sha::smtp::Message message;
    message.to = "alice@example.com";
    message.subject = "test";
    message.body = "body\n";

    try {
        sha::smtp::send(settings, message);
        check(false, "STARTTLS is required");
    } catch (const std::exception& error) {
        const std::string message_text = error.what();
        check(message_text.find("STARTTLS") != std::string::npos, "STARTTLS error mentions it",
              message_text);
    }
    server.finish();
}

void test_rejects_injection() {
    sha::config::Smtp settings;
    settings.host = "127.0.0.1";
    settings.port = 25;
    settings.from = "noreply@example.com";
    settings.starttls = false;

    sha::smtp::Message message;
    message.to = "alice@example.com\r\nBcc: eve@example.com";
    message.subject = "test";
    message.body = "body\n";
    try {
        sha::smtp::send(settings, message);
        check(false, "control characters in the recipient are rejected");
    } catch (const std::exception&) {
        check(true, "control characters in the recipient are rejected");
    }

    message.to = "alice@example.com";
    message.subject = "hello\r\nBcc: eve@example.com";
    try {
        sha::smtp::send(settings, message);
        check(false, "control characters in the subject are rejected");
    } catch (const std::exception&) {
        check(true, "control characters in the subject are rejected");
    }
}

}  // namespace

int main() {
    test_delivery();
    test_auth_plain();
    test_starttls_required();
    test_rejects_injection();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::printf("smtp tests passed\n");
    return 0;
}
