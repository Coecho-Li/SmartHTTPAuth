// SPDX-License-Identifier: GPL-3.0-or-later
#include "cbor.hpp"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <utility>

namespace sha::cbor {

namespace {

constexpr int kMaxDepth = 32;

bool item_equal(const Item& left, const Item& right) {
    if (left.type != right.type) {
        return false;
    }
    switch (left.type) {
        case Type::Unsigned:
            return left.unsigned_value == right.unsigned_value;
        case Type::Negative:
            return left.negative_value == right.negative_value;
        case Type::Bytes:
        case Type::Text:
            return left.bytes == right.bytes;
        case Type::Bool:
            return left.bool_value == right.bool_value;
        case Type::Null:
        case Type::Undefined:
            return true;
        case Type::Float:
            return left.float_value == right.float_value;
        case Type::Array:
        case Type::Map:
            return false;  // not used as map keys in WebAuthn data
    }
    return false;
}

class Parser {
   public:
    explicit Parser(std::string_view data) : data_(data) {}

    Item parse_item(int depth) {
        if (depth > kMaxDepth) {
            throw Error("CBOR nesting is too deep");
        }
        const std::uint8_t initial = read_byte();
        const std::uint8_t major = static_cast<std::uint8_t>(initial >> 5);
        const std::uint8_t additional = static_cast<std::uint8_t>(initial & 0x1f);

        switch (major) {
            case 0: {
                Item item;
                item.type = Type::Unsigned;
                item.unsigned_value = read_unsigned(additional);
                return item;
            }
            case 1: {
                const std::uint64_t value = read_unsigned(additional);
                if (value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
                    throw Error("CBOR negative integer is out of range");
                }
                Item item;
                item.type = Type::Negative;
                item.negative_value = -1 - static_cast<std::int64_t>(value);
                return item;
            }
            case 2:
                return read_string(additional, Type::Bytes);
            case 3:
                return read_string(additional, Type::Text);
            case 4:
                return read_array(additional, depth);
            case 5:
                return read_map(additional, depth);
            case 6: {
                const std::uint64_t tag = read_unsigned(additional);
                Item item = parse_item(depth + 1);
                item.tag = tag;
                item.has_tag = true;
                return item;
            }
            case 7:
                return read_simple(additional);
            default:
                break;
        }
        throw Error("invalid CBOR major type");
    }

    std::size_t position() const { return position_; }

   private:
    std::uint8_t read_byte() {
        if (position_ >= data_.size()) {
            throw Error("truncated CBOR input");
        }
        return static_cast<std::uint8_t>(data_[position_++]);
    }

    std::string_view read_bytes(std::size_t count) {
        if (count > data_.size() - position_) {
            throw Error("truncated CBOR input");
        }
        const std::string_view result = data_.substr(position_, count);
        position_ += count;
        return result;
    }

    std::uint64_t read_unsigned(std::uint8_t additional) {
        if (additional < 24) {
            return additional;
        }
        switch (additional) {
            case 24:
                return read_byte();
            case 25: {
                std::uint64_t value = 0;
                for (int i = 0; i < 2; ++i) {
                    value = (value << 8) | read_byte();
                }
                return value;
            }
            case 26: {
                std::uint64_t value = 0;
                for (int i = 0; i < 4; ++i) {
                    value = (value << 8) | read_byte();
                }
                return value;
            }
            case 27: {
                std::uint64_t value = 0;
                for (int i = 0; i < 8; ++i) {
                    value = (value << 8) | read_byte();
                }
                return value;
            }
            case 31:
                throw Error("indefinite length is not valid here");
            default:
                break;
        }
        throw Error("invalid CBOR additional information");
    }

    Item read_string(std::uint8_t additional, Type type) {
        Item item;
        item.type = type;
        if (additional == 31) {
            // Indefinite length byte/text string: concatenate definite chunks.
            while (true) {
                if (position_ >= data_.size()) {
                    throw Error("truncated CBOR indefinite string");
                }
                if (static_cast<std::uint8_t>(data_[position_]) == 0xff) {
                    ++position_;
                    break;
                }
                const std::uint8_t chunk_initial = read_byte();
                const std::uint8_t chunk_major = static_cast<std::uint8_t>(chunk_initial >> 5);
                const std::uint8_t chunk_additional =
                    static_cast<std::uint8_t>(chunk_initial & 0x1f);
                const std::uint8_t expected = type == Type::Bytes ? 2 : 3;
                if (chunk_major != expected || chunk_additional == 31) {
                    throw Error("invalid CBOR indefinite string chunk");
                }
                const std::uint64_t length = read_unsigned(chunk_additional);
                if (length > data_.size() - position_) {
                    throw Error("truncated CBOR string");
                }
                item.bytes.append(read_bytes(static_cast<std::size_t>(length)));
            }
            return item;
        }
        const std::uint64_t length = read_unsigned(additional);
        if (length > data_.size() - position_) {
            throw Error("CBOR string length exceeds the input");
        }
        item.bytes = std::string(read_bytes(static_cast<std::size_t>(length)));
        return item;
    }

    Item read_array(std::uint8_t additional, int depth) {
        Item item;
        item.type = Type::Array;
        if (additional == 31) {
            while (true) {
                if (position_ >= data_.size()) {
                    throw Error("truncated CBOR indefinite array");
                }
                if (static_cast<std::uint8_t>(data_[position_]) == 0xff) {
                    ++position_;
                    break;
                }
                if (item.array.size() > 4096) {
                    throw Error("CBOR array is too large");
                }
                item.array.push_back(parse_item(depth + 1));
            }
            return item;
        }
        const std::uint64_t length = read_unsigned(additional);
        if (length > 65536) {
            throw Error("CBOR array is too large");
        }
        item.array.reserve(static_cast<std::size_t>(length));
        for (std::uint64_t i = 0; i < length; ++i) {
            item.array.push_back(parse_item(depth + 1));
        }
        return item;
    }

    Item read_map(std::uint8_t additional, int depth) {
        Item item;
        item.type = Type::Map;
        if (additional == 31) {
            while (true) {
                if (position_ >= data_.size()) {
                    throw Error("truncated CBOR indefinite map");
                }
                if (static_cast<std::uint8_t>(data_[position_]) == 0xff) {
                    ++position_;
                    break;
                }
                Item key = parse_item(depth + 1);
                Item value = parse_item(depth + 1);
                add_map_entry(item, std::move(key), std::move(value));
            }
            return item;
        }
        const std::uint64_t length = read_unsigned(additional);
        if (length > 65536) {
            throw Error("CBOR map is too large");
        }
        for (std::uint64_t i = 0; i < length; ++i) {
            Item key = parse_item(depth + 1);
            Item value = parse_item(depth + 1);
            add_map_entry(item, std::move(key), std::move(value));
        }
        return item;
    }

    void add_map_entry(Item& map, Item key, Item value) {
        for (const auto& entry : map.map) {
            if (item_equal(entry.first, key)) {
                throw Error("duplicate CBOR map key");
            }
        }
        map.map.emplace_back(std::move(key), std::move(value));
    }

    Item read_simple(std::uint8_t additional) {
        Item item;
        switch (additional) {
            case 20:
                item.type = Type::Bool;
                item.bool_value = false;
                return item;
            case 21:
                item.type = Type::Bool;
                item.bool_value = true;
                return item;
            case 22:
                item.type = Type::Null;
                return item;
            case 23:
                item.type = Type::Undefined;
                return item;
            case 25: {
                const std::uint16_t high = read_byte();
                const std::uint16_t low = read_byte();
                return make_float(decode_half(static_cast<std::uint16_t>((high << 8) | low)));
            }
            case 26: {
                std::uint32_t bits = 0;
                for (int i = 0; i < 4; ++i) {
                    bits = (bits << 8) | read_byte();
                }
                float value = 0;
                static_assert(sizeof(value) == sizeof(bits));
                std::memcpy(&value, &bits, sizeof(value));
                return make_float(value);
            }
            case 27: {
                std::uint64_t bits = 0;
                for (int i = 0; i < 8; ++i) {
                    bits = (bits << 8) | read_byte();
                }
                double value = 0;
                static_assert(sizeof(value) == sizeof(bits));
                std::memcpy(&value, &bits, sizeof(value));
                return make_float(value);
            }
            case 31:
                throw Error("unexpected CBOR break");
            default:
                break;
        }
        // Simple values 0..19 and 24..31 are not used by WebAuthn data.
        item.type = Type::Unsigned;
        item.unsigned_value = additional;
        return item;
    }

    static double decode_half(std::uint16_t half) {
        const int exponent = (half >> 10) & 0x1f;
        const int mantissa = half & 0x3ff;
        if (exponent == 0) {
            return std::ldexp(static_cast<double>(mantissa), -24);
        }
        if (exponent != 31) {
            return std::ldexp(static_cast<double>(mantissa + 1024), exponent - 25);
        }
        return mantissa == 0 ? std::numeric_limits<double>::infinity()
                             : std::numeric_limits<double>::quiet_NaN();
    }

    static Item make_float(double value) {
        Item item;
        item.type = Type::Float;
        item.float_value = value;
        return item;
    }

    std::string_view data_;
    std::size_t position_ = 0;
};

void append_head(std::string& out, std::uint8_t major, std::uint64_t value) {
    const std::uint8_t prefix = static_cast<std::uint8_t>(major << 5);
    if (value < 24) {
        out.push_back(static_cast<char>(prefix | value));
    } else if (value <= 0xff) {
        out.push_back(static_cast<char>(prefix | 24));
        out.push_back(static_cast<char>(value));
    } else if (value <= 0xffff) {
        out.push_back(static_cast<char>(prefix | 25));
        out.push_back(static_cast<char>((value >> 8) & 0xff));
        out.push_back(static_cast<char>(value & 0xff));
    } else if (value <= 0xffffffffULL) {
        out.push_back(static_cast<char>(prefix | 26));
        for (int shift = 24; shift >= 0; shift -= 8) {
            out.push_back(static_cast<char>((value >> shift) & 0xff));
        }
    } else {
        out.push_back(static_cast<char>(prefix | 27));
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.push_back(static_cast<char>((value >> shift) & 0xff));
        }
    }
}

}  // namespace

Item parse(std::string_view data, std::size_t* consumed) {
    Parser parser(data);
    Item item = parser.parse_item(0);
    if (consumed != nullptr) {
        *consumed = parser.position();
    } else if (parser.position() != data.size()) {
        throw Error("trailing bytes after the CBOR item");
    }
    return item;
}

std::string encode(const Item& item) {
    std::string out;
    if (item.has_tag) {
        append_head(out, 6, item.tag);
    }
    switch (item.type) {
        case Type::Unsigned:
            append_head(out, 0, item.unsigned_value);
            break;
        case Type::Negative:
            append_head(out, 1, static_cast<std::uint64_t>(-1 - item.negative_value));
            break;
        case Type::Bytes:
            append_head(out, 2, item.bytes.size());
            out += item.bytes;
            break;
        case Type::Text:
            append_head(out, 3, item.bytes.size());
            out += item.bytes;
            break;
        case Type::Array:
            append_head(out, 4, item.array.size());
            for (const Item& child : item.array) {
                out += encode(child);
            }
            break;
        case Type::Map:
            append_head(out, 5, item.map.size());
            for (const auto& [key, value] : item.map) {
                out += encode(key);
                out += encode(value);
            }
            break;
        case Type::Bool:
            out.push_back(static_cast<char>(item.bool_value ? 0xf5 : 0xf4));
            break;
        case Type::Null:
            out.push_back(static_cast<char>(0xf6));
            break;
        case Type::Undefined:
            out.push_back(static_cast<char>(0xf7));
            break;
        case Type::Float: {
            out.push_back(static_cast<char>(0xfb));
            std::uint64_t bits = 0;
            static_assert(sizeof(bits) == sizeof(item.float_value));
            std::memcpy(&bits, &item.float_value, sizeof(bits));
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.push_back(static_cast<char>((bits >> shift) & 0xff));
            }
            break;
        }
    }
    return out;
}

const Item* map_find(const Item& map, std::int64_t key) {
    if (map.type != Type::Map) {
        return nullptr;
    }
    const Type key_type = key >= 0 ? Type::Unsigned : Type::Negative;
    for (const auto& [candidate, value] : map.map) {
        if (candidate.type != key_type) {
            continue;
        }
        if (key_type == Type::Unsigned &&
            candidate.unsigned_value == static_cast<std::uint64_t>(key)) {
            return &value;
        }
        if (key_type == Type::Negative && candidate.negative_value == key) {
            return &value;
        }
    }
    return nullptr;
}

const Item* map_find(const Item& map, std::string_view key) {
    if (map.type != Type::Map) {
        return nullptr;
    }
    for (const auto& [candidate, value] : map.map) {
        if (candidate.type == Type::Text && candidate.bytes == key) {
            return &value;
        }
    }
    return nullptr;
}

}  // namespace sha::cbor
