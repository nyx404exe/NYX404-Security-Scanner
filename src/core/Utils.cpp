#include "core/Utils.h"

#include <windows.h>
#include <shlobj.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <random>
#include <sstream>

namespace nyx {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string ToUpperAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
    });
    return s;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string BytesToHex(const uint8_t* data, size_t len, bool upper) {
    static const char* kLower = "0123456789abcdef";
    static const char* kUpper = "0123456789ABCDEF";
    const char* digits = upper ? kUpper : kLower;
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = data[i];
        out.push_back(digits[(b >> 4) & 0xF]);
        out.push_back(digits[b & 0xF]);
    }
    return out;
}

bool HexToBytes(const std::string& hex, std::vector<uint8_t>& out) {
    out.clear();
    std::string cleaned;
    cleaned.reserve(hex.size());
    for (char c : hex) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == ':' || c == '-') continue;
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
        cleaned.push_back(c);
    }
    if (cleaned.empty() || (cleaned.size() % 2) != 0) return false;
    auto val = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        return static_cast<uint8_t>(10 + (c - 'A'));
    };
    out.reserve(cleaned.size() / 2);
    for (size_t i = 0; i < cleaned.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((val(cleaned[i]) << 4) | val(cleaned[i + 1])));
    }
    return true;
}

std::string FormatFileSize(uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    size_t idx = 0;
    while (value >= 1024.0 && idx < 4) {
        value /= 1024.0;
        ++idx;
    }
    std::ostringstream oss;
    if (idx == 0) {
        oss << bytes << " B";
    } else {
        oss << std::fixed << std::setprecision(2) << value << " " << units[idx] << " (" << bytes << " bytes)";
    }
    return oss.str();
}

static std::string SystemTimeToIso(const SYSTEMTIME& st) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u UTC",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string CurrentUtcTimestamp() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    return SystemTimeToIso(st);
}

std::string FileTimeToUtcString(uint64_t fileTime) {
    if (fileTime == 0) return "N/A";
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(fileTime & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>((fileTime >> 32) & 0xFFFFFFFFULL);
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return "Invalid";
    return SystemTimeToIso(st);
}

std::string UnixTimeToUtcString(uint64_t unixSeconds) {
    if (unixSeconds == 0) return "N/A";
    time_t t = static_cast<time_t>(unixSeconds);
    std::tm tmUtc{};
    if (gmtime_s(&tmUtc, &t) != 0) return "Invalid";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
                  tmUtc.tm_year + 1900, tmUtc.tm_mon + 1, tmUtc.tm_mday,
                  tmUtc.tm_hour, tmUtc.tm_min, tmUtc.tm_sec);
    return buf;
}

std::string GenerateScanId() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    uint64_t r = gen();
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "NYX-%04u%02u%02u-%08llX",
                  st.wYear, st.wMonth, st.wDay, static_cast<unsigned long long>(r & 0xFFFFFFFFULL));
    return buf;
}

std::wstring GetAppDataDirectory() {
    PWSTR localAppData = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData) {
        base = localAppData;
        CoTaskMemFree(localAppData);
    } else {
        wchar_t buf[MAX_PATH]{};
        GetTempPathW(MAX_PATH, buf);
        base = buf;
    }
    if (!base.empty() && base.back() != L'\\' && base.back() != L'/') base.push_back(L'\\');
    base += L"NYX404";
    CreateDirectoryW(base.c_str(), nullptr);
    return base;
}

std::wstring EnsureSubDirectory(const std::wstring& sub) {
    std::wstring dir = GetAppDataDirectory() + L"\\" + sub;
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

bool ReadAllBytes(const std::wstring& path, std::vector<uint8_t>& out, uint64_t maxBytes) {
    out.clear();
    HANDLE hFile = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER liSize{};
    if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < 0) {
        CloseHandle(hFile);
        return false;
    }
    uint64_t toRead = static_cast<uint64_t>(liSize.QuadPart);
    if (maxBytes > 0 && toRead > maxBytes) {
        toRead = maxBytes;
    }
    if (toRead > 512ULL * 1024ULL * 1024ULL) { // safety guard for full-buffer read
        CloseHandle(hFile);
        return false;
    }

    out.resize(static_cast<size_t>(toRead));
    size_t offset = 0;
    while (offset < out.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - offset, 1024 * 1024));
        DWORD readBytes = 0;
        if (!ReadFile(hFile, out.data() + offset, chunk, &readBytes, nullptr) || readBytes == 0) {
            break;
        }
        offset += readBytes;
    }
    out.resize(offset);
    CloseHandle(hFile);
    return true;
}

bool WriteAllBytes(const std::wstring& path, const std::vector<uint8_t>& data) {
    HANDLE hFile = CreateFileW(
        path.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    size_t offset = 0;
    bool ok = true;
    while (offset < data.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - offset, 1024 * 1024));
        DWORD written = 0;
        if (!WriteFile(hFile, data.data() + offset, chunk, &written, nullptr) || written != chunk) {
            ok = false;
            break;
        }
        offset += written;
    }
    CloseHandle(hFile);
    return ok;
}

bool ReadAllTextUtf8(const std::wstring& path, std::string& out) {
    std::vector<uint8_t> bytes;
    if (!ReadAllBytes(path, bytes, 64ULL * 1024ULL * 1024ULL)) return false;
    out.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return true;
}

bool WriteAllTextUtf8(const std::wstring& path, const std::string& content) {
    std::vector<uint8_t> bytes(content.begin(), content.end());
    return WriteAllBytes(path, bytes);
}

// --- JSON Implementation ---

const JsonValue* JsonValue::Get(const std::string& key) const {
    if (type != Type::Object) return nullptr;
    auto it = objVal.find(key);
    return it == objVal.end() ? nullptr : &it->second;
}

std::string JsonValue::GetString(const std::string& key, const std::string& def) const {
    const JsonValue* v = Get(key);
    return (v && v->type == Type::String) ? v->strVal : def;
}

double JsonValue::GetDouble(const std::string& key, double def) const {
    const JsonValue* v = Get(key);
    return (v && v->type == Type::Number) ? v->numVal : def;
}

int64_t JsonValue::GetInt(const std::string& key, int64_t def) const {
    const JsonValue* v = Get(key);
    return (v && v->type == Type::Number) ? static_cast<int64_t>(v->numVal) : def;
}

bool JsonValue::GetBool(const std::string& key, bool def) const {
    const JsonValue* v = Get(key);
    return (v && v->type == Type::Bool) ? v->boolVal : def;
}

static void EscapeJsonString(const std::string& s, std::string& out) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

static void DumpJsonRecursive(const JsonValue& v, std::string& out, int indent, int depth) {
    auto pad = [&](int d) {
        if (indent > 0) {
            out.push_back('\n');
            out.append(static_cast<size_t>(d * indent), ' ');
        }
    };
    switch (v.type) {
        case JsonValue::Type::Null:
            out += "null";
            break;
        case JsonValue::Type::Bool:
            out += (v.boolVal ? "true" : "false");
            break;
        case JsonValue::Type::Number: {
            double intPart = 0.0;
            if (std::modf(v.numVal, &intPart) == 0.0 && v.numVal >= -9e15 && v.numVal <= 9e15) {
                out += std::to_string(static_cast<int64_t>(v.numVal));
            } else {
                std::ostringstream oss;
                oss << v.numVal;
                out += oss.str();
            }
            break;
        }
        case JsonValue::Type::String:
            EscapeJsonString(v.strVal, out);
            break;
        case JsonValue::Type::Array: {
            if (v.arrVal.empty()) {
                out += "[]";
                break;
            }
            out.push_back('[');
            for (size_t i = 0; i < v.arrVal.size(); ++i) {
                if (i > 0) out.push_back(',');
                pad(depth + 1);
                DumpJsonRecursive(v.arrVal[i], out, indent, depth + 1);
            }
            pad(depth);
            out.push_back(']');
            break;
        }
        case JsonValue::Type::Object: {
            if (v.objVal.empty()) {
                out += "{}";
                break;
            }
            out.push_back('{');
            size_t i = 0;
            for (const auto& [k, val] : v.objVal) {
                if (i++ > 0) out.push_back(',');
                pad(depth + 1);
                EscapeJsonString(k, out);
                out += (indent > 0 ? ": " : ":");
                DumpJsonRecursive(val, out, indent, depth + 1);
            }
            pad(depth);
            out.push_back('}');
            break;
        }
    }
}

std::string JsonValue::Dump(int indent) const {
    std::string out;
    DumpJsonRecursive(*this, out, indent, 0);
    return out;
}

namespace {
class JsonParser {
public:
    explicit JsonParser(const std::string& src) : s_(src) {}

    std::optional<JsonValue> ParseRoot() {
        SkipWs();
        auto val = ParseValue(0);
        if (!val) return std::nullopt;
        SkipWs();
        if (pos_ != s_.size()) return std::nullopt;
        return val;
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void SkipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    std::optional<JsonValue> ParseValue(int depth) {
        if (depth > 128) return std::nullopt;
        SkipWs();
        if (pos_ >= s_.size()) return std::nullopt;
        char c = s_[pos_];
        if (c == '{') return ParseObject(depth + 1);
        if (c == '[') return ParseArray(depth + 1);
        if (c == '"') {
            auto str = ParseString();
            if (!str) return std::nullopt;
            return JsonValue::MakeString(*str);
        }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            return JsonValue::MakeBool(true);
        }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            return JsonValue::MakeBool(false);
        }
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            return JsonValue::MakeNull();
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return ParseNumber();
        }
        return std::nullopt;
    }

    std::optional<std::string> ParseString() {
        if (pos_ >= s_.size() || s_[pos_] != '"') return std::nullopt;
        ++pos_;
        std::string out;
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return out;
            if (c == '\\') {
                if (pos_ >= s_.size()) return std::nullopt;
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > s_.size()) return std::nullopt;
                        uint32_t cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = s_[pos_++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (10 + h - 'a');
                            else if (h >= 'A' && h <= 'F') cp |= (10 + h - 'A');
                            else return std::nullopt;
                        }
                        if (cp <= 0x7F) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp <= 0x7FF) {
                            out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        }
                        break;
                    }
                    default: return std::nullopt;
                }
            } else {
                out.push_back(c);
            }
        }
        return std::nullopt;
    }

    std::optional<JsonValue> ParseNumber() {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        try {
            double num = std::stod(s_.substr(start, pos_ - start));
            return JsonValue::MakeNumber(num);
        } catch (...) {
            return std::nullopt;
        }
    }

    std::optional<JsonValue> ParseArray(int depth) {
        ++pos_; // '['
        JsonValue arr = JsonValue::MakeArray();
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return arr;
        }
        while (pos_ < s_.size()) {
            auto v = ParseValue(depth);
            if (!v) return std::nullopt;
            arr.arrVal.push_back(std::move(*v));
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == ']') {
                ++pos_;
                return arr;
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

    std::optional<JsonValue> ParseObject(int depth) {
        ++pos_; // '{'
        JsonValue obj = JsonValue::MakeObject();
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return obj;
        }
        while (pos_ < s_.size()) {
            SkipWs();
            auto key = ParseString();
            if (!key) return std::nullopt;
            SkipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') return std::nullopt;
            ++pos_;
            auto val = ParseValue(depth);
            if (!val) return std::nullopt;
            obj.objVal[*key] = std::move(*val);
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == '}') {
                ++pos_;
                return obj;
            }
            return std::nullopt;
        }
        return std::nullopt;
    }
};
} // namespace

std::optional<JsonValue> JsonValue::Parse(const std::string& text) {
    JsonParser parser(text);
    return parser.ParseRoot();
}

} // namespace nyx
