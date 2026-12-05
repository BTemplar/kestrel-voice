#pragma once

#include <cctype>
#include <cstdint>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace kvp::test {

struct JsonValue;
using JsonObject = std::map<std::string, JsonValue>;
using JsonArray = std::vector<JsonValue>;

struct JsonValue {
    std::variant<std::nullptr_t, bool, uint64_t, std::string, JsonArray, JsonObject> data;

    const JsonObject& asObject() const { return std::get<JsonObject>(data); }
    const std::string& asString() const { return std::get<std::string>(data); }
    uint64_t asUInt64() const { return std::get<uint64_t>(data); }
    bool asBool() const { return std::get<bool>(data); }

    const JsonValue& operator[](const std::string& key) const {
        const auto& obj = asObject();
        auto it = obj.find(key);
        if (it == obj.end()) {
            throw std::runtime_error("Missing JSON key: " + key);
        }
        return it->second;
    }
};

class JsonParser {
public:
    static JsonValue parseFile(const std::string& path) {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            throw std::runtime_error("Cannot open JSON file: " + path);
        }
        std::string content((std::istreambuf_iterator<char>(in)),
                            std::istreambuf_iterator<char>());
        JsonParser p(content);
        return p.parseValue();
    }

private:
    explicit JsonParser(const std::string& s) : src_(s) {}

    void skipWs() {
        while (pos_ < src_.size() && std::isspace(static_cast<unsigned char>(src_[pos_]))) {
            ++pos_;
        }
    }

    char peek() {
        skipWs();
        if (pos_ >= src_.size()) throw std::runtime_error("Unexpected EOF");
        return src_[pos_];
    }

    char get() {
        skipWs();
        if (pos_ >= src_.size()) throw std::runtime_error("Unexpected EOF");
        return src_[pos_++];
    }

    std::string parseString() {
        if (get() != '"') throw std::runtime_error("Expected '\"'");
        std::string out;
        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') return out;
            if (c == '\\') {
                if (pos_ >= src_.size()) throw std::runtime_error("Bad escape");
                char e = src_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default: out.push_back(e); break;
                }
            } else {
                out.push_back(c);
            }
        }
        throw std::runtime_error("Unterminated string");
    }

    uint64_t parseNumber() {
        skipWs();
        size_t start = pos_;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            ++pos_;
        }
        if (pos_ == start) throw std::runtime_error("Expected number");
        return std::stoull(src_.substr(start, pos_ - start));
    }

    JsonValue parseValue() {
        char c = peek();
        if (c == '{') {
            get();
            JsonObject obj;
            if (peek() == '}') {
                get();
                return JsonValue{std::move(obj)};
            }
            for (;;) {
                std::string k = parseString();
                if (get() != ':') throw std::runtime_error("Expected ':'");
                obj.emplace(std::move(k), parseValue());
                char sep = get();
                if (sep == '}') break;
                if (sep != ',') throw std::runtime_error("Expected ',' or '}'");
            }
            return JsonValue{std::move(obj)};
        }
        if (c == '[') {
            get();
            JsonArray arr;
            if (peek() == ']') {
                get();
                return JsonValue{std::move(arr)};
            }
            for (;;) {
                arr.push_back(parseValue());
                char sep = get();
                if (sep == ']') break;
                if (sep != ',') throw std::runtime_error("Expected ',' or ']'");
            }
            return JsonValue{std::move(arr)};
        }
        if (c == '"') {
            return JsonValue{parseString()};
        }
        if (c == 't') {
            if (src_.compare(pos_, 4, "true") == 0) {
                pos_ += 4;
                return JsonValue{true};
            }
        }
        if (c == 'f') {
            if (src_.compare(pos_, 5, "false") == 0) {
                pos_ += 5;
                return JsonValue{false};
            }
        }
        if (c == 'n') {
            if (src_.compare(pos_, 4, "null") == 0) {
                pos_ += 4;
                return JsonValue{nullptr};
            }
        }
        return JsonValue{parseNumber()};
    }

    const std::string& src_;
    size_t pos_ = 0;
};

} // namespace kvp::test
