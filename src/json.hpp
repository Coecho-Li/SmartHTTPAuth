// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// A small JSON DOM used for OAuth token/userinfo responses and for the sealed
// OAuth state cookie. It only covers what the service needs; it is not a
// general purpose JSON library.
namespace sha::json {

class Error : public std::runtime_error {
   public:
    explicit Error(std::string message) : std::runtime_error(std::move(message)) {}
};

class Value {
   public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Value() = default;
    explicit Value(bool value);
    explicit Value(double value);
    explicit Value(std::string value);
    explicit Value(std::string_view value);
    explicit Value(const char* value);

    static Value array();
    static Value object();

    Type type() const noexcept { return type_; }
    bool is_null() const noexcept { return type_ == Type::Null; }
    bool is_bool() const noexcept { return type_ == Type::Bool; }
    bool is_number() const noexcept { return type_ == Type::Number; }
    bool is_string() const noexcept { return type_ == Type::String; }
    bool is_array() const noexcept { return type_ == Type::Array; }
    bool is_object() const noexcept { return type_ == Type::Object; }

    bool as_bool(bool fallback = false) const noexcept;
    double as_number(double fallback = 0) const noexcept;
    std::string_view as_string() const noexcept;
    const std::vector<Value>& as_array() const noexcept;
    std::size_t size() const noexcept;

    // Object helpers. `set` replaces an existing key.
    void set(std::string key, Value value);
    const Value* find(std::string_view key) const noexcept;
    bool contains(std::string_view key) const noexcept;

    // Array helper.
    void push(Value value);

    std::string dump() const;

    // Throws json::Error on malformed input, trailing garbage or nesting
    // deeper than 64 levels.
    static Value parse(std::string_view text);

   private:
    Type type_ = Type::Null;
    bool bool_ = false;
    double number_ = 0;
    std::string string_;
    std::vector<Value> array_;
    std::map<std::string, Value, std::less<>> object_;
};

}  // namespace sha::json
