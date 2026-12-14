// SPDX-License-Identifier: GPL-3.0-or-later
#include "json.hpp"

#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <utility>

namespace sha::json {
namespace {

constexpr int kMaxDepth = 64;

void append_utf8(std::string& out, unsigned int code) {
    if (code <= 0x7F) {
        out.push_back(static_cast<char>(code));
    } else if (code <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (code >> 6)));
        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    } else if (code <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (code >> 12)));
        out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (code >> 18)));
        out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    }
}

class Parser {
   public:
    explicit Parser(std::string_view text) : text_(text) {}

    Value run() {
        skip_space();
        Value value = parse_value(0);
        skip_space();
        if (pos_ != text_.size()) {
            fail("trailing characters");
        }
        return value;
    }

   private:
    [[noreturn]] void fail(std::string_view message) const {
        throw Error(std::string(message) + " at JSON offset " + std::to_string(pos_));
    }

    void skip_space() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(char expected) {
        if (pos_ < text_.size() && text_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    void expect(char expected) {
        if (!consume(expected)) {
            fail(std::string("expected '") + expected + "'");
        }
    }

    bool literal(std::string_view word) {
        if (text_.substr(pos_, word.size()) == word) {
            pos_ += word.size();
            return true;
        }
        return false;
    }

    Value parse_value(int depth) {
        if (depth > kMaxDepth) {
            fail("nesting too deep");
        }
        if (pos_ >= text_.size()) {
            fail("unexpected end of input");
        }
        switch (text_[pos_]) {
            case '{':
                return parse_object(depth + 1);
            case '[':
                return parse_array(depth + 1);
            case '"':
                return Value(parse_string());
            case 't':
                if (literal("true")) {
                    return Value(true);
                }
                break;
            case 'f':
                if (literal("false")) {
                    return Value(false);
                }
                break;
            case 'n':
                if (literal("null")) {
                    return Value();
                }
                break;
            default:
                if (text_[pos_] == '-' || (text_[pos_] >= '0' && text_[pos_] <= '9')) {
                    return parse_number();
                }
                break;
        }
        fail("unexpected token");
    }

    Value parse_object(int depth) {
        expect('{');
        Value object = Value::object();
        skip_space();
        if (consume('}')) {
            return object;
        }
        while (true) {
            skip_space();
            if (pos_ >= text_.size() || text_[pos_] != '"') {
                fail("expected an object key");
            }
            std::string key = parse_string();
            skip_space();
            expect(':');
            skip_space();
            object.set(std::move(key), parse_value(depth + 1));
            skip_space();
            if (consume('}')) {
                return object;
            }
            expect(',');
        }
    }

    Value parse_array(int depth) {
        expect('[');
        Value array = Value::array();
        skip_space();
        if (consume(']')) {
            return array;
        }
        while (true) {
            skip_space();
            array.push(parse_value(depth + 1));
            skip_space();
            if (consume(']')) {
                return array;
            }
            expect(',');
        }
    }

    unsigned int parse_hex4() {
        if (pos_ + 4 > text_.size()) {
            fail("truncated \\u escape");
        }
        unsigned int value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text_[pos_++];
            value <<= 4;
            if (c >= '0' && c <= '9') {
                value |= static_cast<unsigned int>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                value |= static_cast<unsigned int>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                value |= static_cast<unsigned int>(c - 'A' + 10);
            } else {
                fail("bad \\u escape");
            }
        }
        return value;
    }

    std::string parse_string() {
        expect('"');
        std::string out;
        while (true) {
            if (pos_ >= text_.size()) {
                fail("unterminated string");
            }
            const char c = text_[pos_++];
            if (c == '"') {
                return out;
            }
            if (static_cast<unsigned char>(c) < 0x20) {
                fail("control character in string");
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= text_.size()) {
                fail("unterminated escape");
            }
            const char escaped = text_[pos_++];
            switch (escaped) {
                case '"':
                case '\\':
                case '/':
                    out.push_back(escaped);
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'u': {
                    const unsigned int first = parse_hex4();
                    unsigned int code = first;
                    if (first >= 0xD800 && first <= 0xDBFF) {
                        if (pos_ + 2 > text_.size() || text_[pos_] != '\\' ||
                            text_[pos_ + 1] != 'u') {
                            fail("missing low surrogate");
                        }
                        pos_ += 2;
                        const unsigned int second = parse_hex4();
                        if (second < 0xDC00 || second > 0xDFFF) {
                            fail("bad low surrogate");
                        }
                        code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                    } else if (first >= 0xDC00 && first <= 0xDFFF) {
                        fail("lone low surrogate");
                    }
                    append_utf8(out, code);
                    break;
                }
                default:
                    fail("unknown escape");
            }
        }
    }

    Value parse_number() {
        const std::size_t start = pos_;
        if (consume('-')) {
            if (pos_ >= text_.size()) {
                fail("truncated number");
            }
        }
        if (consume('0')) {
            if (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                fail("leading zero in number");
            }
        } else {
            if (pos_ >= text_.size() || text_[pos_] < '1' || text_[pos_] > '9') {
                fail("bad number");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (consume('.')) {
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                fail("bad fraction");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                fail("bad exponent");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        }
        const std::string text(text_.substr(start, pos_ - start));
        char* end = nullptr;
        const double number = std::strtod(text.c_str(), &end);
        if (end == nullptr || *end != '\0') {
            fail("bad number");
        }
        return Value(number);
    }

    std::string_view text_;
    std::size_t pos_ = 0;
};

void dump_string(std::string& out, std::string_view value) {
    out.push_back('"');
    static constexpr char kHex[] = "0123456789abcdef";
    for (const unsigned char c : value) {
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[c >> 4]);
                    out.push_back(kHex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

}  // namespace

Value::Value(bool value) : type_(Type::Bool), bool_(value) {}
Value::Value(double value) : type_(Type::Number), number_(value) {}
Value::Value(std::string value) : type_(Type::String), string_(std::move(value)) {}
Value::Value(std::string_view value) : type_(Type::String), string_(value) {}
// Without this overload, a string literal would bind to Value(bool) through the
// standard pointer-to-bool conversion and silently become `true`.
Value::Value(const char* value) : type_(Type::String), string_(value == nullptr ? "" : value) {}

Value Value::array() {
    Value value;
    value.type_ = Type::Array;
    return value;
}

Value Value::object() {
    Value value;
    value.type_ = Type::Object;
    return value;
}

bool Value::as_bool(bool fallback) const noexcept {
    return type_ == Type::Bool ? bool_ : fallback;
}

double Value::as_number(double fallback) const noexcept {
    return type_ == Type::Number ? number_ : fallback;
}

std::string_view Value::as_string() const noexcept {
    return type_ == Type::String ? std::string_view(string_) : std::string_view{};
}

const std::vector<Value>& Value::as_array() const noexcept {
    static const std::vector<Value> empty;
    return type_ == Type::Array ? array_ : empty;
}

std::size_t Value::size() const noexcept {
    if (type_ == Type::Array) {
        return array_.size();
    }
    if (type_ == Type::Object) {
        return object_.size();
    }
    return 0;
}

void Value::set(std::string key, Value value) {
    if (type_ != Type::Object) {
        throw std::logic_error("json::Value::set on a non-object");
    }
    object_.insert_or_assign(std::move(key), std::move(value));
}

const Value* Value::find(std::string_view key) const noexcept {
    if (type_ != Type::Object) {
        return nullptr;
    }
    const auto it = object_.find(key);
    return it == object_.end() ? nullptr : &it->second;
}

bool Value::contains(std::string_view key) const noexcept {
    return find(key) != nullptr;
}

void Value::push(Value value) {
    if (type_ != Type::Array) {
        throw std::logic_error("json::Value::push on a non-array");
    }
    array_.push_back(std::move(value));
}

std::string Value::dump() const {
    std::string out;
    switch (type_) {
        case Type::Null:
            out = "null";
            break;
        case Type::Bool:
            out = bool_ ? "true" : "false";
            break;
        case Type::Number: {
            if (std::isfinite(number_) && std::floor(number_) == number_ &&
                std::fabs(number_) < 1e15) {
                out = std::to_string(static_cast<long long>(number_));
            } else {
                std::ostringstream stream;
                stream << std::setprecision(17) << number_;
                out = stream.str();
            }
            break;
        }
        case Type::String:
            dump_string(out, string_);
            break;
        case Type::Array:
            out.push_back('[');
            for (std::size_t i = 0; i < array_.size(); ++i) {
                if (i != 0) {
                    out.push_back(',');
                }
                out += array_[i].dump();
            }
            out.push_back(']');
            break;
        case Type::Object:
            out.push_back('{');
            {
                bool first = true;
                for (const auto& [key, value] : object_) {
                    if (!first) {
                        out.push_back(',');
                    }
                    first = false;
                    dump_string(out, key);
                    out.push_back(':');
                    out += value.dump();
                }
            }
            out.push_back('}');
            break;
    }
    return out;
}

Value Value::parse(std::string_view text) {
    return Parser(text).run();
}

}  // namespace sha::json
