// SPDX-License-Identifier: GPL-3.0-or-later
#include "i18n.hpp"

#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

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

std::string write_catalog(const fs::path& dir) {
    std::ofstream out(dir / "fr.po", std::ios::binary | std::ios::trunc);
    out << "# French test catalog\n"
           "msgid \"\"\n"
           "msgstr \"\"\n"
           "\"Content-Type: text/plain; charset=UTF-8\\n\"\n"
           "\n"
           "#: src/i18n.cpp\n"
           "msgctxt \"common.back\"\n"
           "msgid \"Back\"\n"
           "msgstr \"Retour\"\n"
           "\n"
           "#: src/i18n.cpp\n"
           "msgctxt \"login.title\"\n"
           "msgid \"Sign in - {}\"\n"
           "msgstr \"Connexion - {}\"\n"
           "\n";
    return (dir / "fr.po").string();
}

}  // namespace

int main() {
    namespace i18n = sha::i18n;

    const fs::path root =
        fs::temp_directory_path() / ("sha-i18n-test-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    if (ec) {
        std::fprintf(stderr, "FAIL: cannot create temp directory\n");
        return 1;
    }
    write_catalog(root);
    // Set before the first i18n call so the runtime discovers this directory.
    ::setenv("SHA_LOCALE_DIR", root.c_str(), 1);
    ::setenv("LANG", "C", 1);
    ::setenv("LC_ALL", "C", 1);
    ::unsetenv("SHA_LANG");

    check(i18n::default_language_tag() == "zh-CN", "default language is zh-CN",
          i18n::default_language_tag());
    check(i18n::language_code() == "zh-CN", "thread-local default is zh-CN",
          i18n::language_code());
    check(i18n::tr("common.back") == "返回", "default catalog translates to Chinese");
    check(i18n::tr("does.not.exist") == "does.not.exist", "unknown keys are returned as-is");

    check(i18n::normalize_language_tag("en") == "en-US", "en maps to en-US");
    check(i18n::normalize_language_tag("zh") == "zh-CN", "zh maps to zh-CN");
    check(i18n::normalize_language_tag("zh_CN") == "zh-CN", "underscore tags are accepted");
    check(i18n::normalize_language_tag("fr") == "fr", "catalog language is discovered");
    check(i18n::normalize_language_tag("zz").empty(), "missing catalog is rejected");

    const auto& languages = i18n::supported_languages();
    auto has_language = [&languages](const std::string& tag) {
        return std::find(languages.begin(), languages.end(), tag) != languages.end();
    };
    check(has_language("auto") && has_language("en-US") && has_language("zh-CN"),
          "built-in languages are listed");
    check(has_language("fr"), "po files in the locale directory are discovered");

    using i18n::negotiate_accept_language;
    check(negotiate_accept_language("") == "zh-CN", "empty Accept-Language uses default");
    check(negotiate_accept_language("en-US,en;q=0.9") == "en-US", "English is negotiated");
    check(negotiate_accept_language("zh-CN,zh;q=0.9,en;q=0.8") == "zh-CN",
          "Chinese is negotiated");
    check(negotiate_accept_language("fr-CA,fr;q=0.9,en;q=0.8") == "fr-CA",
          "discovered locale is preferred");
    check(negotiate_accept_language("de,en;q=0.5") == "en-US",
          "unsupported locales fall through");
    check(negotiate_accept_language("zh;q=0.5,en;q=0.9") == "en-US",
          "quality values are honored");
    check(negotiate_accept_language("de,fr;q=0") == "zh-CN",
          "q=0 entries are ignored");

    {
        i18n::LanguageScope scope("en");
        check(i18n::language_code() == "en-US", "scope selects English",
              i18n::language_code());
        check(i18n::tr("common.back") == "Back", "English falls back to the source table");
        check(i18n::trf("login.title", "blog") == "Sign in - blog", "English formatting works");
        {
            i18n::LanguageScope nested("fr");
            check(i18n::tr("common.back") == "Retour", "discovered catalog is used");
            check(i18n::trf("login.title", "blog") == "Connexion - blog",
                  "placeholders are substituted in translations");
        }
        check(i18n::language_code() == "en-US", "nested scope restores its parent");
    }
    check(i18n::language_code() == "zh-CN", "scope restores the previous language");
    check(i18n::trf("login.title", "blog") == "登录 - blog", "Chinese formatting works");
    check(i18n::trf("login.title", "{x}") == "登录 - {x}",
          "user text containing braces is not reinterpreted");

    fs::remove_all(root, ec);

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("i18n tests passed");
    return 0;
}
