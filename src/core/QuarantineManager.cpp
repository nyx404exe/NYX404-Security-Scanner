#include "core/QuarantineManager.h"
#include "core/CryptoHash.h"
#include "core/Utils.h"

#include <windows.h>
#include <algorithm>
#include <cstring>

namespace nyx {

namespace {

constexpr char kVaultMagic[10] = {'N', 'Y', 'X', '4', '0', '4', 'Q', 'U', 'A', 'R'};
constexpr uint8_t kVaultXorKey = 0xA7;

std::wstring GetVaultDir() {
    return EnsureSubDirectory(L"Quarantine");
}

std::wstring GetIndexPath() {
    return GetVaultDir() + L"\\quarantine.json";
}

bool SaveEntries(const std::vector<QuarantineEntry>& entries) {
    JsonValue arr = JsonValue::MakeArray();
    for (const auto& e : entries) {
        JsonValue obj = JsonValue::MakeObject();
        obj.objVal["id"] = JsonValue::MakeString(e.id);
        obj.objVal["originalPath"] = JsonValue::MakeString(WideToUtf8(e.originalPath));
        obj.objVal["fileName"] = JsonValue::MakeString(WideToUtf8(e.fileName));
        obj.objVal["vaultFilePath"] = JsonValue::MakeString(WideToUtf8(e.vaultFilePath));
        obj.objVal["sha256"] = JsonValue::MakeString(e.sha256);
        obj.objVal["originalSize"] = JsonValue::MakeInt(static_cast<int64_t>(e.originalSize));
        obj.objVal["riskScore"] = JsonValue::MakeInt(e.riskScore);
        obj.objVal["riskLevel"] = JsonValue::MakeString(RiskLevelToString(e.riskLevel));
        obj.objVal["quarantinedAtUtc"] = JsonValue::MakeString(e.quarantinedAtUtc);
        obj.objVal["reason"] = JsonValue::MakeString(e.reason);
        arr.arrVal.push_back(std::move(obj));
    }
    return WriteAllTextUtf8(GetIndexPath(), arr.Dump(2));
}

} // namespace

std::vector<QuarantineEntry> QuarantineManager::LoadEntries() {
    std::vector<QuarantineEntry> entries;
    std::string text;
    if (!ReadAllTextUtf8(GetIndexPath(), text)) return entries;
    auto parsed = JsonValue::Parse(text);
    if (!parsed || parsed->type != JsonValue::Type::Array) return entries;

    for (const auto& item : parsed->arrVal) {
        QuarantineEntry e;
        e.id = item.GetString("id");
        e.originalPath = Utf8ToWide(item.GetString("originalPath"));
        e.fileName = Utf8ToWide(item.GetString("fileName"));
        e.vaultFilePath = Utf8ToWide(item.GetString("vaultFilePath"));
        e.sha256 = item.GetString("sha256");
        e.originalSize = static_cast<uint64_t>(item.GetInt("originalSize", 0));
        e.riskScore = static_cast<int>(item.GetInt("riskScore", 0));
        e.riskLevel = RiskLevelFromString(item.GetString("riskLevel"));
        e.quarantinedAtUtc = item.GetString("quarantinedAtUtc");
        e.reason = item.GetString("reason");
        if (!e.id.empty()) entries.push_back(std::move(e));
    }
    return entries;
}

bool QuarantineManager::QuarantineFile(const ScanResult& scanResult, QuarantineEntry& outEntry, std::string& outError) {
    const std::wstring& srcPath = scanResult.metadata.filePath;
    if (srcPath.empty() || GetFileAttributesW(srcPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        outError = "Source file does not exist.";
        return false;
    }

    std::vector<uint8_t> raw;
    if (!ReadAllBytes(srcPath, raw, 256ULL * 1024ULL * 1024ULL)) {
        outError = "Failed to read file for quarantine (file may exceed 256 MB or be locked).";
        return false;
    }

    std::string id = GenerateScanId();
    std::wstring vaultPath = GetVaultDir() + L"\\" + Utf8ToWide(id) + L".nyx404quar";

    std::vector<uint8_t> wrapped;
    wrapped.resize(sizeof(kVaultMagic) + raw.size());
    std::memcpy(wrapped.data(), kVaultMagic, sizeof(kVaultMagic));
    for (size_t i = 0; i < raw.size(); ++i) {
        wrapped[sizeof(kVaultMagic) + i] = raw[i] ^ kVaultXorKey;
    }

    if (!WriteAllBytes(vaultPath, wrapped)) {
        outError = "Failed to write quarantine vault file.";
        return false;
    }

    if (!DeleteFileW(srcPath.c_str())) {
        DeleteFileW(vaultPath.c_str());
        outError = "Could not remove original file from disk (error " + std::to_string(GetLastError()) + "). Quarantine aborted safely.";
        return false;
    }

    outEntry.id = id;
    outEntry.originalPath = srcPath;
    outEntry.fileName = scanResult.metadata.fileName;
    outEntry.vaultFilePath = vaultPath;
    outEntry.sha256 = scanResult.sha256.empty() ? ComputeSha256Memory(raw.data(), raw.size()) : scanResult.sha256;
    outEntry.originalSize = raw.size();
    outEntry.riskScore = scanResult.riskScore;
    outEntry.riskLevel = scanResult.riskLevel;
    outEntry.quarantinedAtUtc = CurrentUtcTimestamp();
    outEntry.reason = scanResult.summaryVerdict;

    auto entries = LoadEntries();
    entries.insert(entries.begin(), outEntry);
    if (!SaveEntries(entries)) {
        outError = "File vaulted, but failed to update quarantine index.";
        return false;
    }
    return true;
}

bool QuarantineManager::RestoreEntry(const std::string& entryId, bool overwrite, std::string& outError) {
    auto entries = LoadEntries();
    auto it = std::find_if(entries.begin(), entries.end(), [&](const QuarantineEntry& e) { return e.id == entryId; });
    if (it == entries.end()) {
        outError = "Quarantine entry not found.";
        return false;
    }

    if (!overwrite && GetFileAttributesW(it->originalPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
        outError = "A file already exists at the original destination.";
        return false;
    }

    std::vector<uint8_t> wrapped;
    if (!ReadAllBytes(it->vaultFilePath, wrapped) || wrapped.size() < sizeof(kVaultMagic)) {
        outError = "Quarantine vault file is missing or corrupted.";
        return false;
    }
    if (std::memcmp(wrapped.data(), kVaultMagic, sizeof(kVaultMagic)) != 0) {
        outError = "Invalid quarantine vault header.";
        return false;
    }

    std::vector<uint8_t> raw(wrapped.size() - sizeof(kVaultMagic));
    for (size_t i = 0; i < raw.size(); ++i) {
        raw[i] = wrapped[sizeof(kVaultMagic) + i] ^ kVaultXorKey;
    }

    std::string restoredSha = ComputeSha256Memory(raw.data(), raw.size());
    if (!it->sha256.empty() && ToLowerAscii(restoredSha) != ToLowerAscii(it->sha256)) {
        outError = "Integrity check failed: restored SHA256 does not match quarantined record.";
        return false;
    }

    if (!WriteAllBytes(it->originalPath, raw)) {
        outError = "Failed to restore file to original path (check folder permissions).";
        return false;
    }

    DeleteFileW(it->vaultFilePath.c_str());
    entries.erase(it);
    SaveEntries(entries);
    return true;
}

bool QuarantineManager::DeleteEntry(const std::string& entryId, std::string& outError) {
    auto entries = LoadEntries();
    auto it = std::find_if(entries.begin(), entries.end(), [&](const QuarantineEntry& e) { return e.id == entryId; });
    if (it == entries.end()) {
        outError = "Quarantine entry not found.";
        return false;
    }

    if (GetFileAttributesW(it->vaultFilePath.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (!DeleteFileW(it->vaultFilePath.c_str())) {
            outError = "Failed to delete vault artifact (error " + std::to_string(GetLastError()) + ").";
            return false;
        }
    }
    entries.erase(it);
    SaveEntries(entries);
    return true;
}

} // namespace nyx
