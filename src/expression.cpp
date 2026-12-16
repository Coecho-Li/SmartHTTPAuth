// SPDX-License-Identifier: GPL-3.0-or-later
#include "expression.hpp"

#include <cmath>
#include <cstdlib>
#include <map>
#include <memory>
#include <regex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// A deliberately small CEL evaluator for external-identity matching. It covers
// the expression forms that are useful for claim checks: boolean and
// comparison operators, arithmetic, string/list/map access, the common string
// functions, `has`, and the list macros `exists`, `all`, `exists_one`, `map`
// and `filter`. Timestamps, durations, bytes, protobuf messages and custom
// functions are outside the supported subset.
namespace sha::expression {
namespace {

struct Expr {
    enum class Kind {
        NullLit,
        BoolLit,
        StringLit,
        NumberLit,
        ListLit,
        Ident,
        Select,
        Index,
        Call,
        Unary,
        Binary,
        Conditional,
    };

    Kind kind = Kind::NullLit;
    bool bool_value = false;
    double number_value = 0;
    std::string text;  // identifier, field, operator or function name
    bool method = false;
    std::vector<std::unique_ptr<Expr>> args;
};

struct Token {
    enum class Type {
        End,
        Ident,
        String,
        Number,
        True,
        False,
        Null,
        In,
        And,
        Or,
        Not,
        LParen,
        RParen,
        LBracket,
        RBracket,
        Dot,
        Comma,
        Question,
        Colon,
        Eq,
        Ne,
        Lt,
        Le,
        Gt,
        Ge,
        Plus,
        Minus,
        Star,
        Slash,
        Percent,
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
        if (c == '<' && peek(1) == '=') {
            pos_ += 2;
            token.type = Token::Type::Le;
            return token;
        }
        if (c == '>' && peek(1) == '=') {
            pos_ += 2;
            token.type = Token::Type::Ge;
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
            case '[':
                ++pos_;
                token.type = Token::Type::LBracket;
                return token;
            case ']':
                ++pos_;
                token.type = Token::Type::RBracket;
                return token;
            case '.':
                ++pos_;
                token.type = Token::Type::Dot;
                return token;
            case ',':
                ++pos_;
                token.type = Token::Type::Comma;
                return token;
            case '?':
                ++pos_;
                token.type = Token::Type::Question;
                return token;
            case ':':
                ++pos_;
                token.type = Token::Type::Colon;
                return token;
            case '<':
                ++pos_;
                token.type = Token::Type::Lt;
                return token;
            case '>':
                ++pos_;
                token.type = Token::Type::Gt;
                return token;
            case '+':
                ++pos_;
                token.type = Token::Type::Plus;
                return token;
            case '-':
                ++pos_;
                token.type = Token::Type::Minus;
                return token;
            case '*':
                ++pos_;
                token.type = Token::Type::Star;
                return token;
            case '/':
                ++pos_;
                token.type = Token::Type::Slash;
                return token;
            case '%':
                ++pos_;
                token.type = Token::Type::Percent;
                return token;
            case '"':
                token.type = Token::Type::String;
                token.text = read_string();
                return token;
            default:
                break;
        }

        if (c >= '0' && c <= '9') {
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
            } else if (token.text == "null") {
                token.type = Token::Type::Null;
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
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                default:
                    fail("unknown escape in string literal");
            }
        }
        fail("unterminated string literal");
    }

    double read_number() {
        const std::size_t start = pos_;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            ++pos_;
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) {
                ++pos_;
            }
            const std::size_t exponent = pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
            if (pos_ == exponent) {
                fail("bad exponent");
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
        auto expression = parse_conditional();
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

    std::unique_ptr<Expr> node(Expr::Kind kind) {
        auto value = std::make_unique<Expr>();
        value->kind = kind;
        return value;
    }

    std::unique_ptr<Expr> binary(std::string op, std::unique_ptr<Expr> left,
                                 std::unique_ptr<Expr> right) {
        auto value = node(Expr::Kind::Binary);
        value->text = std::move(op);
        value->args.push_back(std::move(left));
        value->args.push_back(std::move(right));
        return value;
    }

    std::unique_ptr<Expr> parse_conditional() {
        if (++depth_ > 128) {
            fail("expression is nested too deeply");
        }
        auto condition = parse_or();
        if (accept(Token::Type::Question)) {
            auto left = parse_conditional();
            expect(Token::Type::Colon, "':'");
            auto right = parse_conditional();
            auto value = node(Expr::Kind::Conditional);
            value->args.push_back(std::move(condition));
            value->args.push_back(std::move(left));
            value->args.push_back(std::move(right));
            --depth_;
            return value;
        }
        --depth_;
        return condition;
    }

    std::unique_ptr<Expr> parse_or() {
        auto left = parse_and();
        while (accept(Token::Type::Or)) {
            left = binary("||", std::move(left), parse_and());
        }
        return left;
    }

    std::unique_ptr<Expr> parse_and() {
        auto left = parse_equality();
        while (accept(Token::Type::And)) {
            left = binary("&&", std::move(left), parse_equality());
        }
        return left;
    }

    std::unique_ptr<Expr> parse_equality() {
        auto left = parse_relation();
        while (current_.type == Token::Type::Eq || current_.type == Token::Type::Ne) {
            const std::string op = current_.type == Token::Type::Eq ? "==" : "!=";
            next();
            left = binary(op, std::move(left), parse_relation());
        }
        return left;
    }

    std::unique_ptr<Expr> parse_relation() {
        auto left = parse_additive();
        while (true) {
            std::string op;
            switch (current_.type) {
                case Token::Type::Lt:
                    op = "<";
                    break;
                case Token::Type::Le:
                    op = "<=";
                    break;
                case Token::Type::Gt:
                    op = ">";
                    break;
                case Token::Type::Ge:
                    op = ">=";
                    break;
                case Token::Type::In:
                    op = "in";
                    break;
                default:
                    return left;
            }
            next();
            left = binary(op, std::move(left), parse_additive());
        }
    }

    std::unique_ptr<Expr> parse_additive() {
        auto left = parse_multiplicative();
        while (current_.type == Token::Type::Plus || current_.type == Token::Type::Minus) {
            const std::string op = current_.type == Token::Type::Plus ? "+" : "-";
            next();
            left = binary(op, std::move(left), parse_multiplicative());
        }
        return left;
    }

    std::unique_ptr<Expr> parse_multiplicative() {
        auto left = parse_unary();
        while (current_.type == Token::Type::Star || current_.type == Token::Type::Slash ||
               current_.type == Token::Type::Percent) {
            std::string op;
            if (current_.type == Token::Type::Star) {
                op = "*";
            } else if (current_.type == Token::Type::Slash) {
                op = "/";
            } else {
                op = "%";
            }
            next();
            left = binary(op, std::move(left), parse_unary());
        }
        return left;
    }

    std::unique_ptr<Expr> parse_unary() {
        if (accept(Token::Type::Not)) {
            auto value = node(Expr::Kind::Unary);
            value->text = "!";
            value->args.push_back(parse_unary());
            return value;
        }
        if (accept(Token::Type::Minus)) {
            auto value = node(Expr::Kind::Unary);
            value->text = "-";
            value->args.push_back(parse_unary());
            return value;
        }
        return parse_postfix();
    }

    std::unique_ptr<Expr> parse_postfix() {
        auto value = parse_primary();
        while (true) {
            if (accept(Token::Type::Dot)) {
                if (current_.type != Token::Type::Ident) {
                    fail("expected a field or method name");
                }
                const std::string name = current_.text;
                next();
                if (accept(Token::Type::LParen)) {
                    auto call = node(Expr::Kind::Call);
                    call->text = name;
                    call->method = true;
                    call->args.push_back(std::move(value));
                    parse_arguments(call->args);
                    if (!known_method(call->text)) {
                        fail("unknown method " + call->text);
                    }
                    value = std::move(call);
                } else {
                    auto select = node(Expr::Kind::Select);
                    select->text = name;
                    select->args.push_back(std::move(value));
                    value = std::move(select);
                }
                continue;
            }
            if (accept(Token::Type::LBracket)) {
                auto index = node(Expr::Kind::Index);
                index->args.push_back(std::move(value));
                index->args.push_back(parse_conditional());
                expect(Token::Type::RBracket, "']'");
                value = std::move(index);
                continue;
            }
            return value;
        }
    }

    void parse_arguments(std::vector<std::unique_ptr<Expr>>& args) {
        if (accept(Token::Type::RParen)) {
            return;
        }
        while (true) {
            args.push_back(parse_conditional());
            if (accept(Token::Type::RParen)) {
                return;
            }
            expect(Token::Type::Comma, "','");
        }
    }

    static bool known_method(const std::string& name) {
        return name == "contains" || name == "startsWith" || name == "endsWith" ||
               name == "matches" || name == "size" || name == "exists" || name == "all" ||
               name == "exists_one" || name == "map" || name == "filter";
    }

    static bool known_function(const std::string& name) {
        return name == "size" || name == "has";
    }

    std::unique_ptr<Expr> parse_primary() {
        auto value = node(Expr::Kind::NullLit);
        switch (current_.type) {
            case Token::Type::String:
                value->kind = Expr::Kind::StringLit;
                value->text = current_.text;
                next();
                return value;
            case Token::Type::Number:
                value->kind = Expr::Kind::NumberLit;
                value->number_value = current_.number;
                next();
                return value;
            case Token::Type::True:
            case Token::Type::False:
                value->kind = Expr::Kind::BoolLit;
                value->bool_value = current_.type == Token::Type::True;
                next();
                return value;
            case Token::Type::Null:
                next();
                return value;
            case Token::Type::Ident: {
                const std::string name = current_.text;
                next();
                if (accept(Token::Type::LParen)) {
                    if (!known_function(name)) {
                        fail("unknown function " + name);
                    }
                    auto call = node(Expr::Kind::Call);
                    call->text = name;
                    parse_arguments(call->args);
                    return call;
                }
                value->kind = Expr::Kind::Ident;
                value->text = name;
                return value;
            }
            case Token::Type::LParen: {
                next();
                auto inner = parse_conditional();
                expect(Token::Type::RParen, "')'");
                return inner;
            }
            case Token::Type::LBracket: {
                next();
                auto list = node(Expr::Kind::ListLit);
                if (!accept(Token::Type::RBracket)) {
                    while (true) {
                        list->args.push_back(parse_conditional());
                        if (accept(Token::Type::RBracket)) {
                            break;
                        }
                        expect(Token::Type::Comma, "','");
                    }
                }
                return list;
            }
            default:
                fail("expected a claim, literal or '('");
        }
    }

    Lexer lexer_;
    Token current_;
    int depth_ = 0;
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

using Bindings = std::map<std::string, json::Value>;

json::Value evaluate(const Expr& expression, const json::Value& claims,
                     const Bindings& bindings);

json::Value null_value() { return json::Value(); }

json::Value string_value(std::string value) { return json::Value(std::move(value)); }

json::Value number_value(double value) { return json::Value(value); }

bool contains(const json::Value& haystack, const json::Value& needle) {
    if (haystack.is_string() && needle.is_string()) {
        return haystack.as_string().find(needle.as_string()) != std::string_view::npos;
    }
    if (haystack.is_array()) {
        for (const json::Value& item : haystack.as_array()) {
            if (value_equal(item, needle)) {
                return true;
            }
        }
    }
    if (haystack.is_object() && needle.is_string()) {
        return haystack.find(needle.as_string()) != nullptr;
    }
    return false;
}

std::size_t size_of(const json::Value& value) {
    switch (value.type()) {
        case json::Value::Type::String:
            return value.as_string().size();
        case json::Value::Type::Array:
        case json::Value::Type::Object:
            return value.size();
        default:
            return 0;
    }
}

const json::Value* resolve_path(const Expr& expression, const json::Value& claims) {
    if (expression.kind == Expr::Kind::Ident) {
        return claims.find(expression.text);
    }
    if (expression.kind == Expr::Kind::Select) {
        const json::Value* parent = resolve_path(*expression.args.at(0), claims);
        if (parent == nullptr || !parent->is_object()) {
            return nullptr;
        }
        return parent->find(expression.text);
    }
    return nullptr;
}

json::Value evaluate_method(const Expr& expression, const json::Value& claims,
                            const Bindings& bindings) {
    const json::Value receiver = evaluate(*expression.args.at(0), claims, bindings);
    const std::string& method = expression.text;

    if (method == "exists" || method == "all" || method == "exists_one" || method == "map" ||
        method == "filter") {
        if (!receiver.is_array() || expression.args.size() != 3 ||
            expression.args[1]->kind != Expr::Kind::Ident) {
            return null_value();
        }
        const std::string variable = expression.args[1]->text;
        const Expr& predicate = *expression.args[2];
        std::size_t matches = 0;
        json::Value mapped = json::Value::array();
        for (const json::Value& item : receiver.as_array()) {
            Bindings scope = bindings;
            scope[variable] = item;
            const json::Value result = evaluate(predicate, claims, scope);
            if (method == "map") {
                mapped.push(result);
                continue;
            }
            const bool matched = truthy(result);
            if (method == "filter") {
                if (matched) {
                    mapped.push(item);
                }
                continue;
            }
            if (matched) {
                ++matches;
                if (method == "exists") {
                    return json::Value(true);
                }
                if (method == "exists_one" && matches > 1) {
                    return json::Value(false);
                }
            }
        }
        if (method == "map" || method == "filter") {
            return mapped;
        }
        if (method == "all") {
            return json::Value(matches == receiver.as_array().size());
        }
        return json::Value(method == "exists" ? false : matches == 1);
    }

    if (method == "size") {
        return number_value(static_cast<double>(size_of(receiver)));
    }
    if (expression.args.size() != 2) {
        return null_value();
    }
    const json::Value argument = evaluate(*expression.args[1], claims, bindings);
    if (method == "contains") {
        return json::Value(contains(receiver, argument));
    }
    if (!receiver.is_string() || !argument.is_string()) {
        return json::Value(false);
    }
    const std::string_view value = receiver.as_string();
    const std::string_view needle = argument.as_string();
    if (method == "startsWith") {
        return json::Value(value.rfind(needle, 0) == 0);
    }
    if (method == "endsWith") {
        return json::Value(value.size() >= needle.size() &&
                           value.substr(value.size() - needle.size()) == needle);
    }
    if (method == "matches") {
        try {
            return json::Value(
                std::regex_search(std::string(value), std::regex(std::string(needle))));
        } catch (const std::regex_error&) {
            return json::Value(false);
        }
    }
    return null_value();
}

json::Value evaluate_call(const Expr& expression, const json::Value& claims,
                          const Bindings& bindings) {
    if (expression.method) {
        return evaluate_method(expression, claims, bindings);
    }
    if (expression.text == "size") {
        if (expression.args.size() != 1) {
            return null_value();
        }
        return number_value(
            static_cast<double>(size_of(evaluate(*expression.args[0], claims, bindings))));
    }
    if (expression.text == "has") {
        if (expression.args.size() != 1) {
            return json::Value(false);
        }
        return json::Value(resolve_path(*expression.args[0], claims) != nullptr);
    }
    return null_value();
}

json::Value evaluate_binary(const Expr& expression, const json::Value& claims,
                            const Bindings& bindings) {
    const std::string& op = expression.text;
    if (op == "&&") {
        return json::Value(truthy(evaluate(*expression.args[0], claims, bindings)) &&
                           truthy(evaluate(*expression.args[1], claims, bindings)));
    }
    if (op == "||") {
        return json::Value(truthy(evaluate(*expression.args[0], claims, bindings)) ||
                           truthy(evaluate(*expression.args[1], claims, bindings)));
    }

    const json::Value left = evaluate(*expression.args[0], claims, bindings);
    const json::Value right = evaluate(*expression.args[1], claims, bindings);

    if (op == "==") {
        return json::Value(value_equal(left, right));
    }
    if (op == "!=") {
        return json::Value(!value_equal(left, right));
    }
    if (op == "in") {
        if (right.is_array()) {
            for (const json::Value& item : right.as_array()) {
                if (value_equal(left, item)) {
                    return json::Value(true);
                }
            }
            return json::Value(false);
        }
        if (right.is_object() && left.is_string()) {
            return json::Value(right.find(left.as_string()) != nullptr);
        }
        return json::Value(false);
    }
    if (op == "+") {
        if (left.is_number() && right.is_number()) {
            return number_value(left.as_number() + right.as_number());
        }
        if (left.is_string() && right.is_string()) {
            return string_value(std::string(left.as_string()) + std::string(right.as_string()));
        }
        if (left.is_array() && right.is_array()) {
            json::Value result = json::Value::array();
            for (const json::Value& item : left.as_array()) {
                result.push(item);
            }
            for (const json::Value& item : right.as_array()) {
                result.push(item);
            }
            return result;
        }
        return null_value();
    }
    if (op == "<" || op == "<=" || op == ">" || op == ">=") {
        int comparison = 0;
        if (left.is_number() && right.is_number()) {
            if (left.as_number() < right.as_number()) {
                comparison = -1;
            } else if (left.as_number() > right.as_number()) {
                comparison = 1;
            }
        } else if (left.is_string() && right.is_string()) {
            const int result = left.as_string().compare(right.as_string());
            comparison = result < 0 ? -1 : result > 0 ? 1 : 0;
        } else {
            return json::Value(false);
        }
        if (op == "<") {
            return json::Value(comparison < 0);
        }
        if (op == "<=") {
            return json::Value(comparison <= 0);
        }
        if (op == ">") {
            return json::Value(comparison > 0);
        }
        return json::Value(comparison >= 0);
    }
    if (!left.is_number() || !right.is_number()) {
        return null_value();
    }
    const double a = left.as_number();
    const double b = right.as_number();
    if (op == "-") {
        return number_value(a - b);
    }
    if (op == "*") {
        return number_value(a * b);
    }
    if (op == "/") {
        return b == 0 ? null_value() : number_value(a / b);
    }
    if (op == "%") {
        return b == 0 ? null_value() : number_value(std::fmod(a, b));
    }
    return null_value();
}

json::Value evaluate(const Expr& expression, const json::Value& claims,
                     const Bindings& bindings) {
    switch (expression.kind) {
        case Expr::Kind::NullLit:
            return null_value();
        case Expr::Kind::BoolLit:
            return json::Value(expression.bool_value);
        case Expr::Kind::StringLit:
            return string_value(expression.text);
        case Expr::Kind::NumberLit:
            return number_value(expression.number_value);
        case Expr::Kind::ListLit: {
            json::Value result = json::Value::array();
            for (const auto& item : expression.args) {
                result.push(evaluate(*item, claims, bindings));
            }
            return result;
        }
        case Expr::Kind::Ident: {
            const auto binding = bindings.find(expression.text);
            if (binding != bindings.end()) {
                return binding->second;
            }
            const json::Value* claim = claims.find(expression.text);
            return claim == nullptr ? null_value() : *claim;
        }
        case Expr::Kind::Select: {
            const json::Value parent = evaluate(*expression.args.at(0), claims, bindings);
            if (!parent.is_object()) {
                return null_value();
            }
            const json::Value* field = parent.find(expression.text);
            return field == nullptr ? null_value() : *field;
        }
        case Expr::Kind::Index: {
            const json::Value container = evaluate(*expression.args.at(0), claims, bindings);
            const json::Value index = evaluate(*expression.args.at(1), claims, bindings);
            if (container.is_array() && index.is_number()) {
                const double raw = std::floor(index.as_number());
                if (raw < 0 || raw >= static_cast<double>(container.size())) {
                    return null_value();
                }
                return container.as_array().at(static_cast<std::size_t>(raw));
            }
            if (container.is_object() && index.is_string()) {
                const json::Value* field = container.find(index.as_string());
                return field == nullptr ? null_value() : *field;
            }
            return null_value();
        }
        case Expr::Kind::Call:
            return evaluate_call(expression, claims, bindings);
        case Expr::Kind::Unary: {
            const json::Value value = evaluate(*expression.args.at(0), claims, bindings);
            if (expression.text == "!") {
                return json::Value(!truthy(value));
            }
            return value.is_number() ? number_value(-value.as_number()) : null_value();
        }
        case Expr::Kind::Binary:
            return evaluate_binary(expression, claims, bindings);
        case Expr::Kind::Conditional:
            return truthy(evaluate(*expression.args.at(0), claims, bindings))
                       ? evaluate(*expression.args.at(1), claims, bindings)
                       : evaluate(*expression.args.at(2), claims, bindings);
    }
    return null_value();
}

std::unique_ptr<Expr> parse(std::string_view text) { return Parser(text).run(); }

}  // namespace

void validate(std::string_view expression) { (void)parse(expression); }

bool evaluate(std::string_view expression, const json::Value& claims) {
    const auto tree = parse(expression);
    const Bindings bindings;
    return truthy(evaluate(*tree, claims, bindings));
}

}  // namespace sha::expression
