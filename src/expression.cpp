// SPDX-License-Identifier: GPL-3.0-or-later
#include "expression.hpp"

#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace sha::expression {
namespace {

struct Expr {
    enum class Kind {
        BoolLit,
        StringLit,
        NumberLit,
        Ident,
        Not,
        And,
        Or,
        Eq,
        Ne,
        Method,
        In,
    };

    Kind kind = Kind::BoolLit;
    bool bool_value = false;
    double number_value = 0;
    std::string text;    // identifier or string literal
    std::string method;  // Method: contains/startsWith/endsWith
    std::unique_ptr<Expr> left;
    std::unique_ptr<Expr> right;
};

struct Token {
    enum class Type {
        End,
        Ident,
        String,
        Number,
        True,
        False,
        And,
        Or,
        Not,
        LParen,
        RParen,
        Dot,
        Eq,
        Ne,
        In,
    };

    Type type = Type::End;
    std::string text;
    double number = 0;
    std::size_t pos = 0;
};

class Lexer {
   public:
    explicit Lexer(std::string_view text) : text_(text) {}

    Token next() {
        while (pos_ < text_.size() && is_space(text_[pos_])) {
            ++pos_;
        }
        Token token;
        token.pos = pos_;
        if (pos_ >= text_.size()) {
            token.type = Token::Type::End;
            return token;
        }

        const char c = text_[pos_];
        if (c == '&' && peek(1) == '&') {
            pos_ += 2;
            token.type = Token::Type::And;
            return token;
        }
        if (c == '|' && peek(1) == '|') {
            pos_ += 2;
            token.type = Token::Type::Or;
            return token;
        }
        if (c == '=' && peek(1) == '=') {
            pos_ += 2;
            token.type = Token::Type::Eq;
            return token;
        }
        if (c == '!' && peek(1) == '=') {
            pos_ += 2;
            token.type = Token::Type::Ne;
            return token;
        }
        switch (c) {
            case '!':
                ++pos_;
                token.type = Token::Type::Not;
                return token;
            case '(':
                ++pos_;
                token.type = Token::Type::LParen;
                return token;
            case ')':
                ++pos_;
                token.type = Token::Type::RParen;
                return token;
            case '.':
                ++pos_;
                token.type = Token::Type::Dot;
                return token;
            case '"':
                token.type = Token::Type::String;
                token.text = read_string();
                return token;
            default:
                break;
        }

        if (c == '-' || (c >= '0' && c <= '9')) {
            token.type = Token::Type::Number;
            token.number = read_number();
            return token;
        }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
            token.type = Token::Type::Ident;
            token.text = read_identifier();
            if (token.text == "true") {
                token.type = Token::Type::True;
            } else if (token.text == "false") {
                token.type = Token::Type::False;
            } else if (token.text == "in") {
                token.type = Token::Type::In;
            }
            return token;
        }
        fail("unexpected character");
    }

   private:
    [[noreturn]] void fail(std::string_view message) const {
        throw std::invalid_argument(std::string(message) + " at expression offset " +
                                    std::to_string(pos_));
    }

    bool is_space(char c) const {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    char peek(std::size_t distance) const {
        return pos_ + distance < text_.size() ? text_[pos_ + distance] : '\0';
    }

    std::string read_identifier() {
        const std::size_t start = pos_;
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            const bool valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                               (c >= '0' && c <= '9') || c == '_';
            if (!valid) {
                break;
            }
            ++pos_;
        }
        return std::string(text_.substr(start, pos_ - start));
    }

    std::string read_string() {
        ++pos_;  // opening quote
        std::string out;
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') {
                return out;
            }
            if (c == '\n') {
                fail("newline in string literal");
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
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                default:
                    fail("unknown escape in string literal");
            }
        }
        fail("unterminated string literal");
    }

    double read_number() {
        const std::size_t start = pos_;
        if (text_[pos_] == '-') {
            ++pos_;
        }
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            ++pos_;
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        }
        const std::string literal(text_.substr(start, pos_ - start));
        char* end = nullptr;
        const double value = std::strtod(literal.c_str(), &end);
        if (end == nullptr || *end != '\0') {
            fail("bad number literal");
        }
        return value;
    }

    std::string_view text_;
    std::size_t pos_ = 0;
};

class Parser {
   public:
    explicit Parser(std::string_view text) : lexer_(text) { next(); }

    std::unique_ptr<Expr> run() {
        auto expression = parse_or();
        if (current_.type != Token::Type::End) {
            fail("unexpected trailing input");
        }
        return expression;
    }

   private:
    [[noreturn]] void fail(std::string_view message) const {
        throw std::invalid_argument(std::string(message) + " at expression offset " +
                                    std::to_string(current_.pos));
    }

    void next() { current_ = lexer_.next(); }

    bool accept(Token::Type type) {
        if (current_.type != type) {
            return false;
        }
        next();
        return true;
    }

    void expect(Token::Type type, std::string_view what) {
        if (current_.type != type) {
            fail(std::string("expected ") + std::string(what));
        }
        next();
    }

    std::unique_ptr<Expr> make_binary(Expr::Kind kind, std::unique_ptr<Expr> left,
                                      std::unique_ptr<Expr> right) {
        auto node = std::make_unique<Expr>();
        node->kind = kind;
        node->left = std::move(left);
        node->right = std::move(right);
        return node;
    }

    std::unique_ptr<Expr> parse_or() {
        auto left = parse_and();
        while (accept(Token::Type::Or)) {
            left = make_binary(Expr::Kind::Or, std::move(left), parse_and());
        }
        return left;
    }

    std::unique_ptr<Expr> parse_and() {
        auto left = parse_unary();
        while (accept(Token::Type::And)) {
            left = make_binary(Expr::Kind::And, std::move(left), parse_unary());
        }
        return left;
    }

    std::unique_ptr<Expr> parse_unary() {
        if (accept(Token::Type::Not)) {
            auto node = std::make_unique<Expr>();
            node->kind = Expr::Kind::Not;
            node->left = parse_unary();
            return node;
        }
        if (accept(Token::Type::LParen)) {
            auto inner = parse_or();
            expect(Token::Type::RParen, "')'");
            return inner;
        }
        return parse_relation();
    }

    std::unique_ptr<Expr> literal_or_ident() {
        auto node = std::make_unique<Expr>();
        switch (current_.type) {
            case Token::Type::String:
                node->kind = Expr::Kind::StringLit;
                node->text = current_.text;
                next();
                return node;
            case Token::Type::Number:
                node->kind = Expr::Kind::NumberLit;
                node->number_value = current_.number;
                next();
                return node;
            case Token::Type::True:
            case Token::Type::False:
                node->kind = Expr::Kind::BoolLit;
                node->bool_value = current_.type == Token::Type::True;
                next();
                return node;
            case Token::Type::Ident:
                node->kind = Expr::Kind::Ident;
                node->text = current_.text;
                next();
                return node;
            default:
                fail("expected a claim or literal");
        }
    }

    std::unique_ptr<Expr> parse_relation() {
        auto left = literal_or_ident();

        if (left->kind == Expr::Kind::Ident && accept(Token::Type::Dot)) {
            if (current_.type != Token::Type::Ident) {
                fail("expected a method name");
            }
            const std::string method = current_.text;
            if (method != "contains" && method != "startsWith" && method != "endsWith") {
                fail("unknown method " + method);
            }
            next();
            expect(Token::Type::LParen, "'('");
            if (current_.type != Token::Type::String) {
                fail("method argument must be a string literal");
            }
            auto argument = std::make_unique<Expr>();
            argument->kind = Expr::Kind::StringLit;
            argument->text = current_.text;
            next();
            expect(Token::Type::RParen, "')'");

            auto node = std::make_unique<Expr>();
            node->kind = Expr::Kind::Method;
            node->text = left->text;
            node->method = method;
            node->left = std::move(argument);
            return node;
        }

        if (current_.type == Token::Type::Eq || current_.type == Token::Type::Ne) {
            const bool equal = current_.type == Token::Type::Eq;
            next();
            auto right = literal_or_ident();
            return make_binary(equal ? Expr::Kind::Eq : Expr::Kind::Ne, std::move(left),
                               std::move(right));
        }

        if (accept(Token::Type::In)) {
            auto right = literal_or_ident();
            return make_binary(Expr::Kind::In, std::move(left), std::move(right));
        }

        return left;
    }

    Lexer lexer_;
    Token current_;
};

bool value_equal(const json::Value& left, const json::Value& right) {
    if (left.type() != right.type()) {
        return false;
    }
    switch (left.type()) {
        case json::Value::Type::Null:
            return true;
        case json::Value::Type::Bool:
            return left.as_bool() == right.as_bool();
        case json::Value::Type::Number:
            return left.as_number() == right.as_number();
        case json::Value::Type::String:
            return left.as_string() == right.as_string();
        case json::Value::Type::Array:
        case json::Value::Type::Object:
            return left.dump() == right.dump();
    }
    return false;
}

json::Value value_of(const Expr& expression, const json::Value& claims) {
    switch (expression.kind) {
        case Expr::Kind::BoolLit:
            return json::Value(expression.bool_value);
        case Expr::Kind::StringLit:
            return json::Value(expression.text);
        case Expr::Kind::NumberLit:
            return json::Value(expression.number_value);
        case Expr::Kind::Ident: {
            const json::Value* claim = claims.find(expression.text);
            return claim == nullptr ? json::Value() : *claim;
        }
        default:
            return json::Value();
    }
}

bool truthy(const json::Value& value) {
    switch (value.type()) {
        case json::Value::Type::Null:
            return false;
        case json::Value::Type::Bool:
            return value.as_bool();
        case json::Value::Type::Number:
            return value.as_number() != 0;
        case json::Value::Type::String:
            return !value.as_string().empty();
        case json::Value::Type::Array:
        case json::Value::Type::Object:
            return value.size() != 0;
    }
    return false;
}

bool contains(const json::Value& haystack, std::string_view needle) {
    if (haystack.is_string()) {
        return haystack.as_string().find(needle) != std::string_view::npos;
    }
    if (haystack.is_array()) {
        for (const json::Value& item : haystack.as_array()) {
            if (item.is_string() && item.as_string() == needle) {
                return true;
            }
        }
    }
    return false;
}

bool evaluate_expr(const Expr& expression, const json::Value& claims) {
    switch (expression.kind) {
        case Expr::Kind::BoolLit:
            return expression.bool_value;
        case Expr::Kind::StringLit:
        case Expr::Kind::NumberLit:
            return truthy(value_of(expression, claims));
        case Expr::Kind::Ident:
            return truthy(value_of(expression, claims));
        case Expr::Kind::Not:
            return !evaluate_expr(*expression.left, claims);
        case Expr::Kind::And:
            return evaluate_expr(*expression.left, claims) &&
                   evaluate_expr(*expression.right, claims);
        case Expr::Kind::Or:
            return evaluate_expr(*expression.left, claims) ||
                   evaluate_expr(*expression.right, claims);
        case Expr::Kind::Eq:
            return value_equal(value_of(*expression.left, claims),
                               value_of(*expression.right, claims));
        case Expr::Kind::Ne:
            return !value_equal(value_of(*expression.left, claims),
                                value_of(*expression.right, claims));
        case Expr::Kind::Method: {
            const json::Value* claim = claims.find(expression.text);
            if (claim == nullptr) {
                return false;
            }
            const std::string_view argument = expression.left->text;
            if (expression.method == "contains") {
                return contains(*claim, argument);
            }
            if (!claim->is_string()) {
                return false;
            }
            const std::string_view value = claim->as_string();
            if (expression.method == "startsWith") {
                return value.rfind(argument, 0) == 0;
            }
            if (value.size() < argument.size()) {
                return false;
            }
            return value.substr(value.size() - argument.size()) == argument;
        }
        case Expr::Kind::In: {
            const json::Value right = value_of(*expression.right, claims);
            const json::Value left = value_of(*expression.left, claims);
            if (!right.is_array()) {
                return false;
            }
            for (const json::Value& item : right.as_array()) {
                if (value_equal(item, left)) {
                    return true;
                }
            }
            return false;
        }
    }
    return false;
}

std::unique_ptr<Expr> parse(std::string_view text) {
    return Parser(text).run();
}

}  // namespace

void validate(std::string_view expression) {
    (void)parse(expression);
}

bool evaluate(std::string_view expression, const json::Value& claims) {
    const auto tree = parse(expression);
    return evaluate_expr(*tree, claims);
}

}  // namespace sha::expression
