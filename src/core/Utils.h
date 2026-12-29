#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace nyx {

std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);
std::string ToLowerAscii(std::string s);
std::string ToUpperAscii(std::string s);
std::string TrimAscii(const std::string& s);

std::string BytesToHex(const uint8_t* data, size_t len, bool upper = false);
bool HexToBytes(const std::string& hex, std::vector<uint8_t>& out);

std::string FormatFileSize(uint64_t bytes);
std::string CurrentUtcTimestamp();
std::string FileTimeToUtcString(uint64_t fileTime);
std::string UnixTimeToUtcString(uint64_t unixSeconds);
std::string GenerateScanId();

std::wstring GetAppDataDirectory();
std::wstring EnsureSubDirectory(const std::wstring& sub);

bool ReadAllTextUtf8(const std::wstring& path, std::string& out);
bool WriteAllTextUtf8(const std::wstring& path, const std::string& content);
bool ReadAllBytes(const std::wstring& path, std::vector<uint8_t>& out, uint64_t maxBytes = 0);
bool WriteAllBytes(const std::wstring& path, const std::vector<uint8_t>& data);

// Lightweight self-contained JSON value representation
struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool boolVal = false;
    double numVal = 0.0;
    std::string strVal;
    std::vector<JsonValue> arrVal;
    std::map<std::string, JsonValue> objVal;

    static JsonValue MakeNull() { return JsonValue{}; }
    static JsonValue MakeBool(bool b) { JsonValue v; v.type = Type::Bool; v.boolVal = b; return v; }
    static JsonValue MakeNumber(double n) { JsonValue v; v.type = Type::Number; v.numVal = n; return v; }
    static JsonValue MakeInt(int64_t n) { JsonValue v; v.type = Type::Number; v.numVal = static_cast<double>(n); return v; }
    static JsonValue MakeString(const std::string& s) { JsonValue v; v.type = Type::String; v.strVal = s; return v; }
    static JsonValue MakeArray() { JsonValue v; v.type = Type::Array; return v; }
    static JsonValue MakeObject() { JsonValue v; v.type = Type::Object; return v; }

    const JsonValue* Get(const std::string& key) const;
    std::string GetString(const std::string& key, const std::string& def = "") const;
    double GetDouble(const std::string& key, double def = 0.0) const;
    int64_t GetInt(const std::string& key, int64_t def = 0) const;
    bool GetBool(const std::string& key, bool def = false) const;

    std::string Dump(int indent = 2) const;
    static std::optional<JsonValue> Parse(const std::string& text);
};

} // namespace nyx
