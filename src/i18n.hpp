// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace sha::i18n {

// A BCP 47-ish language tag stored in lower-case hyphenated form ("en-us",
// "zh-cn", "de"). Source code uses stable message keys; the English text in
// the source table is the gettext msgid and every other language comes from
// po/<locale>.po, so Weblate can add new languages without recompiling.
struct Lang {
    std::string code;

    Lang() = default;
    explicit Lang(std::string value) : code(std::move(value)) {}

    bool operator==(const Lang& other) const { return code == other.code; }
    bool operator!=(const Lang& other) const { return code != other.code; }

    static const Lang En;
    static const Lang Zh;
};

// `setting` is "auto", "en", "en-US", "zh", "zh-CN", or any language with a
// po/<lang>.po catalog. "auto" follows SHA_LANG and then LC_ALL/LC_MESSAGES/
// LANGUAGE/LANG, falling back to Simplified Chinese (the original UI language)
// and then English when no catalog is installed.
void set_language_setting(const std::string& setting);
Lang current_language();
std::string language_code();
const std::vector<std::string>& supported_languages();

// Restores the previous thread-local language when it goes out of scope.
// Used around HTTP requests and asynchronous mail delivery.
class LanguageScope {
   public:
    explicit LanguageScope(const std::string& setting);
    ~LanguageScope();
    LanguageScope(const LanguageScope&) = delete;
    LanguageScope& operator=(const LanguageScope&) = delete;

   private:
    std::string previous_;
};

// Returns the canonical tag ("zh-CN", "en-US", "de-DE", ...) when the
// language is available (English or backed by a .po catalog), or an empty
// string.
std::string normalize_language_tag(std::string raw);
bool language_available(const std::string& setting);
std::string language_label(const std::string& code);
std::string default_language_tag();

// Picks the best available language from an Accept-Language header. Returns
// the default language when the header is empty or matches nothing.
std::string negotiate_accept_language(std::string_view header);

std::string tr(std::string_view key);
std::string tr_args(std::string_view key, const std::vector<std::string>& args);

namespace i18n_detail {

inline std::string to_str(const std::string& s) { return s; }
inline std::string to_str(std::string_view s) { return std::string(s); }
inline std::string to_str(const char* s) { return s ? std::string(s) : std::string{}; }
inline std::string to_str(bool b) { return b ? "true" : "false"; }
template <typename T, typename = std::enable_if_t<std::is_integral_v<T>>>
std::string to_str(T v) {
    return std::to_string(v);
}

}  // namespace i18n_detail

template <typename... Args>
std::string trf(std::string_view key, Args&&... args) {
    std::vector<std::string> v;
    v.reserve(sizeof...(Args));
    (v.push_back(i18n_detail::to_str(std::forward<Args>(args))), ...);
    return tr_args(key, v);
}

}  // namespace sha::i18n
