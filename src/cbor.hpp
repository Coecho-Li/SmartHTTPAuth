// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Minimal CBOR decoder used by the WebAuthn module. It covers the data model
// that authenticators emit (definite and indefinite arrays/maps/strings,
// integers, byte strings, text strings, booleans, null and floats) and is not
// intended as a general-purpose CBOR library.
namespace sha::cbor {

class Error : public std::runtime_error {
   public:
    explicit Error(std::string message) : std::runtime_error(std::move(message)) {}
};

enum class Type {
    Unsigned,
    Negative,
    Bytes,
    Text,
    Array,
    Map,
    Bool,
    Null,
    Undefined,
    Float,
};

struct Item {
    Type type = Type::Null;
    // Unsigned holds the value; Negative holds the actual signed value.
    std::uint64_t unsigned_value = 0;
    std::int64_t negative_value = 0;
    std::string bytes;  // byte and text strings
    std::vector<Item> array;
    std::vector<std::pair<Item, Item>> map;
    bool bool_value = false;
    double float_value = 0;
    std::uint64_t tag = 0;
    bool has_tag = false;
};

// Parses exactly one item. Throws cbor::Error on malformed input or when
// trailing bytes remain. `consumed`, when set, receives the number of bytes
// the first item occupied and trailing bytes are allowed.
Item parse(std::string_view data, std::size_t* consumed = nullptr);

// Serialises an item. Used by tests and by small internal encodings.
std::string encode(const Item& item);

// Map lookup helpers. Keys are compared by value; duplicate keys are rejected
// during parsing so a lookup is unambiguous.
const Item* map_find(const Item& map, std::int64_t key);
const Item* map_find(const Item& map, std::string_view key);

}  // namespace sha::cbor
