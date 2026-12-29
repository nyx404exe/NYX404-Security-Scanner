#include "core/AbuseChClient.h"
#include "core/Utils.h"

#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <string>

namespace nyx {

namespace {

bool HttpPostWinHttp(
    const wchar_t* host,
    const wchar_t* path,
    const std::string& authKey,
    const std::string& contentType,
    const std::string& body,
    DWORD& outStatus,
    std::string& outResponse,
    std::string& outError) {

    outStatus = 0;
    outResponse.clear();
    outError.clear();

    HINTERNET hSession = WinHttpOpen(L"NYX404-SecurityScanner/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        outError = "Failed to initialize WinHTTP session.";
        return false;
    }
    WinHttpSetTimeouts(hSession, 5000, 8000, 8000, 12000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        outError = "Failed to connect to abuse.ch host.";
        return false;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", path, nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        outError = "Failed to create WinHTTP POST request.";
        return false;
    }

    std::wstring headers = L"Auth-Key: " + Utf8ToWide(TrimAscii(authKey)) +
                           L"\r\nContent-Type: " + Utf8ToWide(contentType) +
                           L"\r\nAccept: application/json\r\n";

    BOOL ok = WinHttpSendRequest(
        hRequest,
        headers.c_str(),
        static_cast<DWORD>(headers.size()),
        const_cast<char*>(body.data()),
        static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()),
        0);

    if (!ok || !WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD err = GetLastError();
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        outError = "abuse.ch request failed (WinHTTP error " + std::to_string(err) + ").";
        return false;
    }

    DWORD statusSize = sizeof(outStatus);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &outStatus, &statusSize, WINHTTP_NO_HEADER_INDEX);

    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (WinHttpReadData(hRequest, chunk.data(), avail, &read) && read > 0) {
            chunk.resize(read);
            outResponse += chunk;
        } else {
            break;
        }
        if (outResponse.size() > 2 * 1024 * 1024) break;
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return true;
}

} // namespace

void AbuseChClient::ParseMalwareBazaarJson(const std::string& jsonText, AbuseChResult& inOut) {
    auto root = JsonValue::Parse(jsonText);
    if (!root) return;
    std::string status = root->GetString("query_status");
    if (status != "ok") return;

    const JsonValue* data = root->Get("data");
    if (!data || data->type != JsonValue::Type::Array || data->arrVal.empty()) return;

    const JsonValue& item = data->arrVal.front();
    inOut.malwareBazaarFound = true;
    if (inOut.signatureFamily.empty()) inOut.signatureFamily = item.GetString("signature");
    if (inOut.fileType.empty()) inOut.fileType = item.GetString("file_type");
    if (inOut.firstSeenUtc.empty()) inOut.firstSeenUtc = item.GetString("first_seen");
    if (inOut.lastSeenUtc.empty()) inOut.lastSeenUtc = item.GetString("last_seen");
    if (inOut.originCountry.empty()) inOut.originCountry = item.GetString("origin_country");
    if (inOut.reporter.empty()) inOut.reporter = item.GetString("reporter");
    std::string sha = item.GetString("sha256_hash");
    if (!sha.empty() && inOut.referenceUrl.empty()) {
        inOut.referenceUrl = "https://bazaar.abuse.ch/sample/" + sha + "/";
    }

    if (const JsonValue* tags = item.Get("tags"); tags && tags->type == JsonValue::Type::Array) {
        for (const auto& t : tags->arrVal) {
            if (t.type == JsonValue::Type::String && !t.strVal.empty()) {
                if (std::find(inOut.tags.begin(), inOut.tags.end(), t.strVal) == inOut.tags.end()) {
                    inOut.tags.push_back(t.strVal);
                }
            }
        }
    }
}

void AbuseChClient::ParseThreatFoxJson(const std::string& jsonText, AbuseChResult& inOut) {
    auto root = JsonValue::Parse(jsonText);
    if (!root) return;
    std::string status = root->GetString("query_status");
    if (status != "ok") return;

    const JsonValue* data = root->Get("data");
    if (!data || data->type != JsonValue::Type::Array || data->arrVal.empty()) return;

    const JsonValue& item = data->arrVal.front();
    inOut.threatFoxFound = true;
    std::string malPrint = item.GetString("malware_printable");
    if (inOut.signatureFamily.empty()) {
        inOut.signatureFamily = !malPrint.empty() ? malPrint : item.GetString("malware");
    }
    if (inOut.threatType.empty()) inOut.threatFoxFound = true, inOut.threatType = item.GetString("threat_type");
    int64_t conf = item.GetInt("confidence_level", 0);
    if (conf > inOut.confidenceLevel) inOut.confidenceLevel = static_cast<int>(conf);
    if (inOut.firstSeenUtc.empty()) inOut.firstSeenUtc = item.GetString("first_seen");
    if (inOut.lastSeenUtc.empty()) inOut.lastSeenUtc = item.GetString("last_seen");
    if (inOut.reporter.empty()) inOut.reporter = item.GetString("reporter");
    std::string ref = item.GetString("reference");
    if (!ref.empty() && inOut.referenceUrl.empty()) inOut.referenceUrl = ref;

    if (const JsonValue* tags = item.Get("tags"); tags && tags->type == JsonValue::Type::Array) {
        for (const auto& t : tags->arrVal) {
            if (t.type == JsonValue::Type::String && !t.strVal.empty()) {
                if (std::find(inOut.tags.begin(), inOut.tags.end(), t.strVal) == inOut.tags.end()) {
                    inOut.tags.push_back(t.strVal);
                }
            }
        }
    }
}

AbuseChResult AbuseChClient::LookupHash(const std::string& sha256, const std::string& authKey) {
    AbuseChResult res;
    res.queried = true;

    if (authKey.empty()) {
        res.errorOccurred = true;
        res.errorMessage = "abuse.ch Auth-Key is not configured in Settings.";
        return res;
    }
    if (sha256.size() != 64) {
        res.errorOccurred = true;
        res.errorMessage = "Invalid SHA256 hash format.";
        return res;
    }

    std::string shaLow = ToLowerAscii(sha256);

    // 1. Query MalwareBazaar
    DWORD mbStatus = 0;
    std::string mbResp, mbErr;
    bool mbOk = HttpPostWinHttp(
        L"mb-api.abuse.ch",
        L"/api/v1/",
        authKey,
        "application/x-www-form-urlencoded",
        "query=get_info&hash=" + shaLow,
        mbStatus,
        mbResp,
        mbErr);

    if (mbOk && mbStatus >= 200 && mbStatus < 300) {
        ParseMalwareBazaarJson(mbResp, res);
    }

    // 2. Query ThreatFox
    DWORD tfStatus = 0;
    std::string tfResp, tfErr;
    bool tfOk = HttpPostWinHttp(
        L"threatfox-api.abuse.ch",
        L"/api/v1/",
        authKey,
        "application/json",
        "{\"query\":\"search_hash\",\"hash\":\"" + shaLow + "\"}",
        tfStatus,
        tfResp,
        tfErr);

    if (tfOk && tfStatus >= 200 && tfStatus < 300) {
        ParseThreatFoxJson(tfResp, res);
    }

    if (!mbOk && !tfOk) {
        res.errorOccurred = true;
        res.errorMessage = !mbErr.empty() ? mbErr : tfErr;
    } else if (mbStatus == 401 || mbStatus == 403 || tfStatus == 401 || tfStatus == 403) {
        res.errorOccurred = true;
        res.errorMessage = "abuse.ch authentication failed. Check Auth-Key.";
    } else if (!res.malwareBazaarFound && !res.threatFoxFound) {
        res.errorMessage = "Hash not found in MalwareBazaar or ThreatFox databases.";
    }

    return res;
}

} // namespace nyx
