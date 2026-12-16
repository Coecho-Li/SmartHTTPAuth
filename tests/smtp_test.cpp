// SPDX-License-Identifier: GPL-3.0-or-later
#include "smtp.hpp"

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>

#include "fake_smtp.hpp"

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

using sha::test::base64_encode;
using sha::test::FakeSmtpServer;
using sha::test::wrap;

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
