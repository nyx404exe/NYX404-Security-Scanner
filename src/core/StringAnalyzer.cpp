#include "core/StringAnalyzer.h"
#include "core/Utils.h"

#include <windows.h>
#include <algorithm>
#include <cctype>
#include <unordered_set>

namespace nyx {

namespace {

bool IsPrintableAscii(uint8_t c) {
    return (c >= 0x20 && c <= 0x7E);
}

bool LooksLikeIpv4(const std::string& s) {
    int dots = 0;
    int part = 0;
    int digits = 0;
    for (char c : s) {
        if (c == '.') {
            if (digits == 0 || part > 255) return false;
            ++dots;
            part = 0;
            digits = 0;
        } else if (c >= '0' && c <= '9') {
            part = part * 10 + (c - '0');
            ++digits;
            if (digits > 3 || part > 255) return false;
        } else {
            return false;
        }
    }
    if (dots != 3 || digits == 0 || part > 255) return false;
    // Filter common version strings like 1.0.0.0 or 0.0.0.0
    if (s == "0.0.0.0" || s == "1.0.0.0" || s == "127.0.0.1") return false;
    return true;
}

void AddUniqueCapped(std::vector<std::string>& vec, std::unordered_set<std::string>& seen, const std::string& val, size_t cap = 64) {
    if (vec.size() >= cap) return;
    if (seen.insert(val).second) {
        vec.push_back(val);
    }
}

void ClassifyString(const std::string& s, StringFindings& f, std::unordered_set<std::string>& seen) {
    if (s.size() < 5) return;
    std::string low = ToLowerAscii(s);

    // URLs
    if (low.find("http://") != std::string::npos ||
        low.find("https://") != std::string::npos ||
        low.find("ftp://") != std::string::npos ||
        low.find("ws://") != std::string::npos ||
        low.find("wss://") != std::string::npos ||
        low.find(".onion") != std::string::npos) {
        AddUniqueCapped(f.urls, seen, s, 80);
    }

    // Bare IPv4 check (exact or embedded token)
    if (LooksLikeIpv4(s)) {
        AddUniqueCapped(f.ipAddresses, seen, s, 40);
    }

    // UNC paths
    if (s.size() >= 5 && s[0] == '\\' && s[1] == '\\' && std::isalnum(static_cast<unsigned char>(s[2]))) {
        AddUniqueCapped(f.uncPaths, seen, s, 40);
    }

    // Registry persistence / sensitive keys
    if (low.find("currentversion\\run") != std::string::npos ||
        low.find("currentversion\\policies") != std::string::npos ||
        low.find("winlogon\\shell") != std::string::npos ||
        low.find("winlogon\\userinit") != std::string::npos ||
        low.find("currentcontrolset\\services") != std::string::npos ||
        low.find("image file execution options") != std::string::npos ||
        low.find("hkey_local_machine\\software") != std::string::npos ||
        low.find("hkey_current_user\\software") != std::string::npos) {
        AddUniqueCapped(f.registryKeys, seen, s, 40);
    }

    // Suspicious commands / living-off-the-land / shell execution
    static const char* kCmdTerms[] = {
        "powershell", "cmd.exe /c", "wscript", "cscript", "mshta", "rundll32",
        "regsvr32", "certutil", "bitsadmin", "schtasks", "vssadmin delete",
        "wbadmin delete", "bcdedit /set", "wmic shadowcopy", "net user ",
        "net localgroup", "reg add ", "sc create ", "-encodedcommand", "-enc ",
        "invoke-expression", "downloadstring", "bypass -noprofile"
    };
    for (const char* term : kCmdTerms) {
        if (low.find(term) != std::string::npos) {
            AddUniqueCapped(f.suspiciousCommands, seen, s, 50);
            break;
        }
    }

    // Ransomware / crypto extortion terms
    static const char* kRansomTerms[] = {
        "your files have been encrypted", "decrypt_instruction", "readme_decrypt",
        "bitcoin", "monero", "xmr", "ransom", "shadowcopy", "torbrowser",
        "recover your files", "private key", "aes-256", "chacha20"
    };
    for (const char* term : kRansomTerms) {
        if (low.find(term) != std::string::npos) {
            AddUniqueCapped(f.cryptoOrRansomTerms, seen, s, 40);
            break;
        }
    }

    // Keylogger / spyware / credential theft terms
    static const char* kSpyTerms[] = {
        "keylogger", "keystroke", "getasynckeystate", "clipboard", "screenshot",
        "logins.json", "cookies.sqlite", "login data", "web data", "lsass",
        "mimikatz", "sekurlsa", "telegram", "discord.com/api/webhooks",
        "webhook", "webcam", "microphone"
    };
    for (const char* term : kSpyTerms) {
        if (low.find(term) != std::string::npos) {
            AddUniqueCapped(f.keyloggerOrSpyTerms, seen, s, 40);
            break;
        }
    }

    if (low.find(".pdb") != std::string::npos ||
        (s.size() >= 6 && std::isalpha(static_cast<unsigned char>(s[0])) && s[1] == ':' && s[2] == '\\')) {
        AddUniqueCapped(f.pdbOrFilePaths, seen, s, 40);
    }

    if (f.sampleStrings.size() < 250) {
        f.sampleStrings.push_back(s);
    }
}

} // namespace

StringFindings StringAnalyzer::AnalyzeBuffer(const uint8_t* data, size_t size, size_t minLen) {
    StringFindings f;
    if (!data || size == 0) return f;

    std::unordered_set<std::string> seen;
    std::string cur;
    cur.reserve(256);

    // 1. ASCII pass
    for (size_t i = 0; i < size; ++i) {
        uint8_t c = data[i];
        if (IsPrintableAscii(c)) {
            if (cur.size() < 512) cur.push_back(static_cast<char>(c));
        } else {
            if (cur.size() >= minLen) {
                f.totalStringsExtracted++;
                ClassifyString(cur, f, seen);
            }
            cur.clear();
        }
    }
    if (cur.size() >= minLen) {
        f.totalStringsExtracted++;
        ClassifyString(cur, f, seen);
    }
    cur.clear();

    // 2. UTF-16LE pass
    for (size_t i = 0; i + 1 < size; i += 2) {
        uint8_t lo = data[i];
        uint8_t hi = data[i + 1];
        if (hi == 0 && IsPrintableAscii(lo)) {
            if (cur.size() < 512) cur.push_back(static_cast<char>(lo));
        } else {
            if (cur.size() >= minLen) {
                f.totalStringsExtracted++;
                ClassifyString(cur, f, seen);
            }
            cur.clear();
        }
    }
    if (cur.size() >= minLen) {
        f.totalStringsExtracted++;
        ClassifyString(cur, f, seen);
    }

    return f;
}

StringFindings StringAnalyzer::AnalyzeFile(const std::wstring& filePath, uint64_t maxScanBytes) {
    std::vector<uint8_t> buf;
    if (!ReadAllBytes(filePath, buf, maxScanBytes)) {
        return {};
    }
    StringFindings res = AnalyzeBuffer(buf.data(), buf.size(), 5);

    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(filePath.c_str(), GetFileExInfoStandard, &fad)) {
        uint64_t totalSize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        if (totalSize > maxScanBytes) res.truncated = true;
    }
    return res;
}

} // namespace nyx
