// SPDX-License-Identifier: GPL-3.0-or-later
#include "log.hpp"

#include <cstdio>
#include <string>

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

void check_equals(const std::string& actual, const std::string& expected,
                  const char* message) {
    check(actual == expected, message, "got: " + actual);
}

void test_text_format() {
    const std::string line = sha::log::format_line(
        sha::log::Format::Text, sha::log::Level::Info, "request",
        {{"status", "200"}, {"path", "/x y"}, {"empty", ""}}, 0);
    check_equals(line,
                 "1970-01-01T00:00:00.000Z level=info msg=request status=200 "
                 "path=\"/x y\" empty=\"\"",
                 "text format quotes values with spaces");

    const std::string quoted = sha::log::format_line(
        sha::log::Format::Text, sha::log::Level::Warn, "bad \"input\"",
        {{"detail", "a=b\\c"}}, 1'700'000'001'234);
    check_equals(quoted,
                 "2023-11-14T22:13:21.234Z level=warn msg=\"bad \\\"input\\\"\" "
                 "detail=\"a=b\\\\c\"",
                 "text format escapes quotes, equals and backslashes");
}

void test_json_format() {
    const std::string line = sha::log::format_line(
        sha::log::Format::Json, sha::log::Level::Error, "request failed",
        {{"status", "500"},
         {"path", "/x"},
         {"ip", "127.0.0.1"},
         {"flag", "true"},
         {"ratio", "1e3"},
         {"negative", "-3"},
         {"empty", ""}},
        0);
    check_equals(line,
                 "{\"ts\":\"1970-01-01T00:00:00.000Z\",\"level\":\"error\","
                 "\"msg\":\"request failed\",\"status\":500,\"path\":\"/x\","
                 "\"ip\":\"127.0.0.1\",\"flag\":true,\"ratio\":\"1e3\","
                 "\"negative\":-3,\"empty\":\"\"}",
                 "json format quotes strings and keeps numbers unquoted");
}

void test_json_escaping() {
    const std::string line = sha::log::format_line(
        sha::log::Format::Json, sha::log::Level::Info, "quote \" tab \t newline \n",
        {{"text", "back\\slash"}}, 0);
    check(line.find("\"quote \\\" tab \\t newline \\n\"") != std::string::npos,
          "json escapes the message", line);
    check(line.find("\"text\":\"back\\\\slash\"") != std::string::npos,
          "json escapes field values", line);
}

void test_configure() {
    sha::log::configure(sha::log::Format::Json);
    check(sha::log::format() == sha::log::Format::Json, "configure switches the format");
    sha::log::configure(sha::log::Format::Text);
    check(sha::log::format() == sha::log::Format::Text, "configure switches back");
}

}  // namespace

int main() {
    test_text_format();
    test_json_format();
    test_json_escaping();
    test_configure();

    if (failures != 0) {
        std::fprintf(stderr, "%d log check(s) failed\n", failures);
        return 1;
    }
    std::puts("log tests passed");
    return 0;
}
