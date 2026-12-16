// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Helpers shared by the SMTP and authentication tests: a one-shot SMTP server
// on loopback and just enough base64 to inspect what the client sent.

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

namespace sha::test {

inline std::string base64_encode(std::string_view data) {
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

inline std::string base64_decode(std::string_view data) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') {
            return c - 'A';
        }
        if (c >= 'a' && c <= 'z') {
            return c - 'a' + 26;
        }
        if (c >= '0' && c <= '9') {
            return c - '0' + 52;
        }
        if (c == '+') {
            return 62;
        }
        if (c == '/') {
            return 63;
        }
        return -1;
    };
    std::string out;
    out.reserve(data.size() / 4 * 3);
    unsigned int buffer = 0;
    int bits = 0;
    for (const char c : data) {
        if (c == '=') {
            break;
        }
        const int digit = value(c);
        if (digit < 0) {
            continue;  // ignore line breaks and other whitespace
        }
        buffer = (buffer << 6) | static_cast<unsigned int>(digit);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((buffer >> bits) & 0xff));
        }
    }
    return out;
}

inline std::string wrap(std::string_view text, std::size_t width) {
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

    FakeSmtpServer(const FakeSmtpServer&) = delete;
    FakeSmtpServer& operator=(const FakeSmtpServer&) = delete;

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

// Returns the decoded text after the header block of a captured message.
inline std::string decoded_body(std::string_view received) {
    const std::size_t end = received.find("\n\n");
    if (end == std::string_view::npos) {
        return {};
    }
    std::string_view body = received.substr(end + 2);
    // Drop the SMTP terminator line.
    const std::size_t dot = body.rfind("\n.");
    if (dot != std::string_view::npos) {
        body = body.substr(0, dot);
    }
    return base64_decode(body);
}

}  // namespace sha::test
