#include "core/VirusTotalClient.h"
#include "core/Utils.h"

#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <string>

namespace nyx {

VirusTotalResult VirusTotalClient::ParseFileReportJson(const std::string& jsonText) {
    VirusTotalResult res;
    res.queried = true;

    auto root = JsonValue::Parse(jsonText);
    if (!root) {
        res.errorOccurred = true;
        res.errorMessage = "Invalid JSON response from VirusTotal.";
        return res;
    }

    if (const JsonValue* err = root->Get("error")) {
        res.errorOccurred = true;
        res.errorMessage = err->GetString("message", "VirusTotal API returned an error.");
        return res;
    }

    const JsonValue* data = root->Get("data");
    if (!data) {
        res.errorOccurred = true;
        res.errorMessage = "Missing 'data' object in VirusTotal response.";
        return res;
    }

    res.found = true;
    std::string id = data->GetString("id");
    if (!id.empty()) {
        res.permalink = "https://www.virustotal.com/gui/file/" + id;
    }

    const JsonValue* attrs = data->Get("attributes");
    if (!attrs) return res;

    res.communityReputation = static_cast<int>(attrs->GetInt("reputation", 0));
    int64_t analysisEpoch = attrs->GetInt("last_analysis_date", 0);
    if (analysisEpoch > 0) {
        res.scanDateUtc = UnixTimeToUtcString(static_cast<uint64_t>(analysisEpoch));
    }

    if (const JsonValue* votes = attrs->Get("total_votes")) {
        res.votesHarmless = static_cast<int>(votes->GetInt("harmless", 0));
        res.votesMalicious = static_cast<int>(votes->GetInt("malicious", 0));
    }

    if (const JsonValue* stats = attrs->Get("last_analysis_stats")) {
        res.maliciousCount = static_cast<int>(stats->GetInt("malicious", 0));
        res.suspiciousCount = static_cast<int>(stats->GetInt("suspicious", 0));
        res.undetectedCount = static_cast<int>(stats->GetInt("undetected", 0));
        res.harmlessCount = static_cast<int>(stats->GetInt("harmless", 0));
        res.timeoutCount = static_cast<int>(stats->GetInt("timeout", 0));
        res.totalEngines = res.maliciousCount + res.suspiciousCount + res.undetectedCount + res.harmlessCount + res.timeoutCount;
    }

    if (const JsonValue* results = attrs->Get("last_analysis_results"); results && results->type == JsonValue::Type::Object) {
        for (const auto& [engine, obj] : results->objVal) {
            VtEngineResult er;
            er.engineName = engine;
            er.category = obj.GetString("category", "undetected");
            er.result = obj.GetString("result", "");
            res.engineResults.push_back(std::move(er));
        }
        // Sort malicious/suspicious engines first
        std::sort(res.engineResults.begin(), res.engineResults.end(), [](const VtEngineResult& a, const VtEngineResult& b) {
            auto rank = [](const std::string& cat) {
                if (cat == "malicious") return 0;
                if (cat == "suspicious") return 1;
                if (cat == "undetected") return 2;
                return 3;
            };
            int ra = rank(a.category), rb = rank(b.category);
            if (ra != rb) return ra < rb;
            return a.engineName < b.engineName;
        });
    }

    return res;
}

VirusTotalResult VirusTotalClient::LookupHash(const std::string& sha256, const std::string& apiKey) {
    VirusTotalResult res;
    res.queried = true;

    if (apiKey.empty()) {
        res.errorOccurred = true;
        res.errorMessage = "VirusTotal API key is not configured in Settings.";
        return res;
    }
    if (sha256.size() != 64) {
        res.errorOccurred = true;
        res.errorMessage = "Invalid SHA256 hash format.";
        return res;
    }

    HINTERNET hSession = WinHttpOpen(L"NYX404-SecurityScanner/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        res.errorOccurred = true;
        res.errorMessage = "Failed to initialize WinHTTP session.";
        return res;
    }

    WinHttpSetTimeouts(hSession, 5000, 8000, 8000, 12000);

    HINTERNET hConnect = WinHttpConnect(hSession, L"www.virustotal.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        res.errorOccurred = true;
        res.errorMessage = "Failed to connect to www.virustotal.com.";
        return res;
    }

    std::wstring path = L"/api/v3/files/" + Utf8ToWide(ToLowerAscii(sha256));
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", path.c_str(), nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        res.errorOccurred = true;
        res.errorMessage = "Failed to create WinHTTP request.";
        return res;
    }

    std::wstring headers = L"x-apikey: " + Utf8ToWide(TrimAscii(apiKey)) + L"\r\nAccept: application/json\r\n";
    BOOL sent = WinHttpSendRequest(hRequest, headers.c_str(), static_cast<DWORD>(headers.size()),
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (!sent || !WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD err = GetLastError();
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        res.errorOccurred = true;
        res.errorMessage = "VirusTotal request failed (WinHTTP error " + std::to_string(err) + ").";
        return res;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);

    std::string body;
    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (WinHttpReadData(hRequest, chunk.data(), avail, &read) && read > 0) {
            chunk.resize(read);
            body += chunk;
        } else {
            break;
        }
        if (body.size() > 4 * 1024 * 1024) break;
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (statusCode == 404) {
        res.found = false;
        res.errorOccurred = false;
        res.errorMessage = "Hash not found in VirusTotal database (file was NOT uploaded).";
        return res;
    }
    if (statusCode == 401 || statusCode == 403) {
        res.errorOccurred = true;
        res.errorMessage = "VirusTotal authentication failed (HTTP " + std::to_string(statusCode) + "). Check API key.";
        return res;
    }
    if (statusCode == 429) {
        res.errorOccurred = true;
        res.errorMessage = "VirusTotal API rate limit exceeded (HTTP 429).";
        return res;
    }
    if (statusCode < 200 || statusCode >= 300) {
        res.errorOccurred = true;
        res.errorMessage = "VirusTotal returned HTTP " + std::to_string(statusCode) + ".";
        return res;
    }

    return ParseFileReportJson(body);
}

} // namespace nyx
