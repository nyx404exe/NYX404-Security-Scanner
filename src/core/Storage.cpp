#include "core/Storage.h"
#include "core/CryptoHash.h"
#include "core/DetectionEngine.h"
#include "core/Utils.h"

#include <windows.h>
#include <shlobj.h>

namespace nyx {

namespace {

std::wstring SettingsPath() { return GetAppDataDirectory() + L"\\settings.json"; }
std::wstring VtKeyPath()    { return GetAppDataDirectory() + L"\\vt_key.bin"; }
std::wstring AbuseKeyPath() { return GetAppDataDirectory() + L"\\abuse_key.bin"; }
std::wstring HistoryPath()  { return GetAppDataDirectory() + L"\\history.json"; }
std::wstring SigsPath()     { return GetAppDataDirectory() + L"\\signatures.json"; }

std::vector<std::wstring> DefaultWatchedFolders() {
    std::vector<std::wstring> folders;
    auto addKnown = [&](REFKNOWNFOLDERID id) {
        PWSTR p = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p)) && p) {
            folders.emplace_back(p);
            CoTaskMemFree(p);
        }
    };
    addKnown(FOLDERID_Downloads);
    addKnown(FOLDERID_Desktop);
    return folders;
}

JsonValue ScanResultToJson(const ScanResult& r) {
    JsonValue obj = JsonValue::MakeObject();
    obj.objVal["scanId"] = JsonValue::MakeString(r.scanId);
    obj.objVal["scannedAtUtc"] = JsonValue::MakeString(r.scannedAtUtc);
    obj.objVal["fileName"] = JsonValue::MakeString(WideToUtf8(r.metadata.fileName));
    obj.objVal["filePath"] = JsonValue::MakeString(WideToUtf8(r.metadata.filePath));
    obj.objVal["fileSize"] = JsonValue::MakeInt(static_cast<int64_t>(r.metadata.fileSize));
    obj.objVal["sha256"] = JsonValue::MakeString(r.sha256);
    obj.objVal["md5"] = JsonValue::MakeString(r.md5);
    obj.objVal["riskScore"] = JsonValue::MakeInt(r.riskScore);
    obj.objVal["riskLevel"] = JsonValue::MakeString(RiskLevelToString(r.riskLevel));
    obj.objVal["summaryVerdict"] = JsonValue::MakeString(r.summaryVerdict);
    obj.objVal["scanDurationMs"] = JsonValue::MakeNumber(r.scanDurationMs);
    obj.objVal["signatureStatus"] = JsonValue::MakeString(r.signature.statusText);
    obj.objVal["signed"] = JsonValue::MakeBool(r.signature.isSigned);
    obj.objVal["trusted"] = JsonValue::MakeBool(r.signature.isTrusted);
    obj.objVal["signerSubject"] = JsonValue::MakeString(r.signature.signer.subject);
    obj.objVal["overallEntropy"] = JsonValue::MakeNumber(r.entropy.overallEntropy);
    obj.objVal["reportText"] = JsonValue::MakeString(r.technicalReportText);

    JsonValue inds = JsonValue::MakeArray();
    for (const auto& i : r.indicators) {
        JsonValue iv = JsonValue::MakeObject();
        iv.objVal["id"] = JsonValue::MakeString(i.id);
        iv.objVal["title"] = JsonValue::MakeString(i.title);
        iv.objVal["description"] = JsonValue::MakeString(i.description);
        iv.objVal["evidence"] = JsonValue::MakeString(i.evidence);
        iv.objVal["category"] = JsonValue::MakeInt(static_cast<int>(i.category));
        iv.objVal["severity"] = JsonValue::MakeInt(static_cast<int>(i.severity));
        iv.objVal["scoreWeight"] = JsonValue::MakeInt(i.scoreWeight);
        inds.arrVal.push_back(std::move(iv));
    }
    obj.objVal["indicators"] = std::move(inds);
    return obj;
}

ScanResult ScanResultFromJson(const JsonValue& obj) {
    ScanResult r;
    r.scanCompleted = true;
    r.scanId = obj.GetString("scanId");
    r.scannedAtUtc = obj.GetString("scannedAtUtc");
    r.metadata.fileName = Utf8ToWide(obj.GetString("fileName"));
    r.metadata.filePath = Utf8ToWide(obj.GetString("filePath"));
    r.metadata.fileSize = static_cast<uint64_t>(obj.GetInt("fileSize", 0));
    r.sha256 = obj.GetString("sha256");
    r.md5 = obj.GetString("md5");
    r.riskScore = static_cast<int>(obj.GetInt("riskScore", 0));
    r.riskLevel = RiskLevelFromString(obj.GetString("riskLevel"));
    r.summaryVerdict = obj.GetString("summaryVerdict");
    r.scanDurationMs = obj.GetDouble("scanDurationMs", 0.0);
    r.signature.checked = true;
    r.signature.statusText = obj.GetString("signatureStatus");
    r.signature.isSigned = obj.GetBool("signed");
    r.signature.isTrusted = obj.GetBool("trusted");
    r.signature.signer.subject = obj.GetString("signerSubject");
    r.entropy.overallEntropy = obj.GetDouble("overallEntropy", 0.0);
    r.technicalReportText = obj.GetString("reportText");

    if (const JsonValue* inds = obj.Get("indicators"); inds && inds->type == JsonValue::Type::Array) {
        for (const auto& iv : inds->arrVal) {
            DetectionIndicator ind;
            ind.id = iv.GetString("id");
            ind.title = iv.GetString("title");
            ind.description = iv.GetString("description");
            ind.evidence = iv.GetString("evidence");
            ind.category = static_cast<IndicatorCategory>(iv.GetInt("category", 0));
            ind.severity = static_cast<IndicatorSeverity>(iv.GetInt("severity", 0));
            ind.scoreWeight = static_cast<int>(iv.GetInt("scoreWeight", 0));
            r.indicators.push_back(std::move(ind));
        }
    }
    return r;
}

} // namespace

AppSettings Storage::LoadSettings() {
    AppSettings s;
    std::string txt;
    if (ReadAllTextUtf8(SettingsPath(), txt)) {
        if (auto root = JsonValue::Parse(txt)) {
            s.realtimeEnabled = root->GetBool("realtimeEnabled", false);
            s.autoCheckVirusTotalHash = root->GetBool("autoCheckVirusTotalHash", true);
            s.autoCheckAbuseChHash = root->GetBool("autoCheckAbuseChHash", true);
            s.notifyOnCleanRealtime = root->GetBool("notifyOnCleanRealtime", false);
            s.maxStringScanBytes = static_cast<uint64_t>(root->GetInt("maxStringScanBytes", 32 * 1024 * 1024));
            if (const JsonValue* arr = root->Get("watchedFolders"); arr && arr->type == JsonValue::Type::Array) {
                for (const auto& item : arr->arrVal) {
                    if (item.type == JsonValue::Type::String && !item.strVal.empty()) {
                        s.watchedFolders.push_back(Utf8ToWide(item.strVal));
                    }
                }
            }
        }
    }
    if (s.watchedFolders.empty()) {
        s.watchedFolders = DefaultWatchedFolders();
    }

    std::vector<uint8_t> enc;
    if (ReadAllBytes(VtKeyPath(), enc) && !enc.empty()) {
        UnprotectSecretDpapi(enc, s.vtApiKey);
    }
    std::vector<uint8_t> encAbuse;
    if (ReadAllBytes(AbuseKeyPath(), encAbuse) && !encAbuse.empty()) {
        UnprotectSecretDpapi(encAbuse, s.abuseChKey);
    }

    auto readEnvUtf8 = [](const wchar_t* name) -> std::string {
        wchar_t buf[512]{};
        DWORD n = GetEnvironmentVariableW(name, buf, static_cast<DWORD>(std::size(buf)));
        if (n > 0 && n < std::size(buf)) return TrimAscii(WideToUtf8(std::wstring(buf, n)));
        return {};
    };
    if (s.vtApiKey.empty()) s.vtApiKey = readEnvUtf8(L"NYX404_VT_API_KEY");
    if (s.abuseChKey.empty()) s.abuseChKey = readEnvUtf8(L"NYX404_ABUSECH_AUTH_KEY");
    return s;
}

bool Storage::SaveSettings(const AppSettings& s) {
    JsonValue root = JsonValue::MakeObject();
    root.objVal["realtimeEnabled"] = JsonValue::MakeBool(s.realtimeEnabled);
    root.objVal["autoCheckVirusTotalHash"] = JsonValue::MakeBool(s.autoCheckVirusTotalHash);
    root.objVal["autoCheckAbuseChHash"] = JsonValue::MakeBool(s.autoCheckAbuseChHash);
    root.objVal["notifyOnCleanRealtime"] = JsonValue::MakeBool(s.notifyOnCleanRealtime);
    root.objVal["maxStringScanBytes"] = JsonValue::MakeInt(static_cast<int64_t>(s.maxStringScanBytes));

    JsonValue arr = JsonValue::MakeArray();
    for (const auto& f : s.watchedFolders) {
        arr.arrVal.push_back(JsonValue::MakeString(WideToUtf8(f)));
    }
    root.objVal["watchedFolders"] = std::move(arr);

    bool ok = WriteAllTextUtf8(SettingsPath(), root.Dump(2));

    if (s.vtApiKey.empty()) {
        DeleteFileW(VtKeyPath().c_str());
    } else {
        std::vector<uint8_t> enc;
        if (ProtectSecretDpapi(s.vtApiKey, enc)) {
            ok = ok && WriteAllBytes(VtKeyPath(), enc);
        }
    }
    if (s.abuseChKey.empty()) {
        DeleteFileW(AbuseKeyPath().c_str());
    } else {
        std::vector<uint8_t> enc;
        if (ProtectSecretDpapi(s.abuseChKey, enc)) {
            ok = ok && WriteAllBytes(AbuseKeyPath(), enc);
        }
    }
    return ok;
}

std::vector<ScanResult> Storage::LoadHistory() {
    std::vector<ScanResult> out;
    std::string txt;
    if (!ReadAllTextUtf8(HistoryPath(), txt)) return out;
    auto parsed = JsonValue::Parse(txt);
    if (!parsed || parsed->type != JsonValue::Type::Array) return out;
    for (const auto& item : parsed->arrVal) {
        out.push_back(ScanResultFromJson(item));
    }
    return out;
}

bool Storage::AppendHistory(const ScanResult& result, size_t maxEntries) {
    auto list = LoadHistory();
    list.insert(list.begin(), result);
    if (list.size() > maxEntries) list.resize(maxEntries);

    JsonValue arr = JsonValue::MakeArray();
    for (const auto& r : list) {
        arr.arrVal.push_back(ScanResultToJson(r));
    }
    return WriteAllTextUtf8(HistoryPath(), arr.Dump(2));
}

bool Storage::ClearHistory() {
    return DeleteFileW(HistoryPath().c_str()) != 0 || GetLastError() == ERROR_FILE_NOT_FOUND;
}

std::vector<LocalSignature> Storage::LoadSignatures() {
    std::vector<LocalSignature> sigs = DetectionEngine::GetBuiltInSignatures();
    std::string txt;
    if (!ReadAllTextUtf8(SigsPath(), txt)) return sigs;
    auto parsed = JsonValue::Parse(txt);
    if (!parsed || parsed->type != JsonValue::Type::Array) return sigs;

    for (const auto& item : parsed->arrVal) {
        LocalSignature s;
        s.id = item.GetString("id");
        s.name = item.GetString("name");
        s.sha256 = ToLowerAscii(item.GetString("sha256"));
        s.hexPattern = item.GetString("hexPattern");
        s.asciiMarker = item.GetString("asciiMarker");
        s.category = static_cast<IndicatorCategory>(item.GetInt("category", 0));
        s.severity = static_cast<IndicatorSeverity>(item.GetInt("severity", 4));
        s.description = item.GetString("description");
        s.isBuiltIn = false;
        if (!s.name.empty() && (!s.sha256.empty() || !s.hexPattern.empty() || !s.asciiMarker.empty())) {
            sigs.push_back(std::move(s));
        }
    }
    return sigs;
}

bool Storage::SaveCustomSignatures(const std::vector<LocalSignature>& allSignatures) {
    JsonValue arr = JsonValue::MakeArray();
    for (const auto& s : allSignatures) {
        if (s.isBuiltIn) continue;
        JsonValue item = JsonValue::MakeObject();
        item.objVal["id"] = JsonValue::MakeString(s.id);
        item.objVal["name"] = JsonValue::MakeString(s.name);
        item.objVal["sha256"] = JsonValue::MakeString(s.sha256);
        item.objVal["hexPattern"] = JsonValue::MakeString(s.hexPattern);
        item.objVal["asciiMarker"] = JsonValue::MakeString(s.asciiMarker);
        item.objVal["category"] = JsonValue::MakeInt(static_cast<int>(s.category));
        item.objVal["severity"] = JsonValue::MakeInt(static_cast<int>(s.severity));
        item.objVal["description"] = JsonValue::MakeString(s.description);
        arr.arrVal.push_back(std::move(item));
    }
    return WriteAllTextUtf8(SigsPath(), arr.Dump(2));
}

} // namespace nyx
