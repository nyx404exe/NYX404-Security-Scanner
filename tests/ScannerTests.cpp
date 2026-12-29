#include "core/CryptoHash.h"
#include "core/AbuseChClient.h"
#include "core/DetectionEngine.h"
#include "core/PeParser.h"
#include "core/QuarantineManager.h"
#include "core/RealtimeMonitor.h"
#include "core/ScannerService.h"
#include "core/StringAnalyzer.h"
#include "core/Utils.h"
#include "core/VirusTotalClient.h"

#include <windows.h>
#include <cassert>
#include <cmath>
#include <cstring>
#include <iostream>
#include <vector>

using namespace nyx;

#define NYX_CHECK(cond, msg)                                                              \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            std::cerr << "[FAIL] " << __FUNCTION__ << ": " << (msg) << "\n";              \
            return false;                                                                 \
        }                                                                                 \
    } while (0)

static bool TestCryptoAndEntropy() {
    // NIST SHA256("")
    std::string emptySha = ComputeSha256Memory(nullptr, 0);
    NYX_CHECK(emptySha == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
              "SHA256 empty vector mismatch");

    // NIST SHA256("abc")
    const uint8_t abc[] = {'a', 'b', 'c'};
    std::string abcSha = ComputeSha256Memory(abc, 3);
    NYX_CHECK(abcSha == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
              "SHA256 'abc' vector mismatch");

    // Entropy: uniform 0..255 -> 8.0 bits/byte
    std::vector<uint8_t> uniform(256);
    for (size_t i = 0; i < 256; ++i) uniform[i] = static_cast<uint8_t>(i);
    double eMax = ComputeShannonEntropy(uniform.data(), uniform.size());
    NYX_CHECK(std::abs(eMax - 8.0) < 0.001, "Uniform entropy should be 8.0");

    // Entropy: all zeros -> 0.0
    std::vector<uint8_t> zeros(512, 0);
    double eZero = ComputeShannonEntropy(zeros.data(), zeros.size());
    NYX_CHECK(std::abs(eZero) < 0.001, "Zero entropy should be 0.0");

    // DPAPI roundtrip
    std::vector<uint8_t> enc;
    std::string dec;
    NYX_CHECK(ProtectSecretDpapi("nyx404_secret_key_test", enc), "DPAPI protect failed");
    NYX_CHECK(UnprotectSecretDpapi(enc, dec), "DPAPI unprotect failed");
    NYX_CHECK(dec == "nyx404_secret_key_test", "DPAPI roundtrip mismatch");
    return true;
}

static bool TestMalformedPeSafety() {
    // 1. Empty buffer
    PeInfo p1 = PeParser::ParseFromBuffer(nullptr, 0, 0);
    NYX_CHECK(!p1.isValidPe && p1.isMalformed, "Empty buffer should be marked malformed");

    // 2. Out-of-bounds e_lfanew
    std::vector<uint8_t> buf(256, 0);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x7FFFFFF0;
    PeInfo p2 = PeParser::ParseFromBuffer(buf.data(), buf.size(), buf.size());
    NYX_CHECK(!p2.isValidPe && p2.isMalformed, "OOB e_lfanew should be rejected safely");

    // 3. Negative e_lfanew
    dos->e_lfanew = -16;
    PeInfo p3 = PeParser::ParseFromBuffer(buf.data(), buf.size(), buf.size());
    NYX_CHECK(!p3.isValidPe && p3.isMalformed, "Negative e_lfanew should be rejected safely");

    // 4. Valid minimal PE64 with suspicious W+X UPX0 section
    std::vector<uint8_t> peBuf(2048, 0);
    auto* d = reinterpret_cast<IMAGE_DOS_HEADER*>(peBuf.data());
    d->e_magic = IMAGE_DOS_SIGNATURE;
    d->e_lfanew = 0x80;
    *reinterpret_cast<uint32_t*>(peBuf.data() + 0x80) = IMAGE_NT_SIGNATURE;
    auto* fh = reinterpret_cast<IMAGE_FILE_HEADER*>(peBuf.data() + 0x84);
    fh->Machine = IMAGE_FILE_MACHINE_AMD64;
    fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto* opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64*>(peBuf.data() + 0x84 + sizeof(IMAGE_FILE_HEADER));
    opt->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    opt->AddressOfEntryPoint = 0x1000;
    opt->SizeOfHeaders = 0x400;
    auto* sh = reinterpret_cast<IMAGE_SECTION_HEADER*>(peBuf.data() + 0x84 + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER64));
    std::memcpy(sh->Name, "UPX0\0\0\0\0", 8);
    sh->VirtualAddress = 0x1000;
    sh->Misc.VirtualSize = 0x2000;
    sh->PointerToRawData = 0x400;
    sh->SizeOfRawData = 0x200;
    sh->Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;

    PeInfo p4 = PeParser::ParseFromBuffer(peBuf.data(), peBuf.size(), peBuf.size());
    NYX_CHECK(p4.isValidPe && p4.is64Bit, "Valid crafted PE64 should parse");
    NYX_CHECK(p4.sections.size() == 1 && p4.sections[0].isSuspicious, "W+X UPX0 section should be flagged suspicious");
    return true;
}

static bool TestStringsAndHeuristics() {
    const char blob[] =
        "http://example-c2.onion/payload\0"
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        "vssadmin delete shadows /all /quiet\0"
        "your files have been encrypted\0";
    StringFindings sf = StringAnalyzer::AnalyzeBuffer(
        reinterpret_cast<const uint8_t*>(blob), sizeof(blob), 5);
    NYX_CHECK(!sf.urls.empty(), "Expected .onion URL extraction");
    NYX_CHECK(!sf.registryKeys.empty(), "Expected Run key extraction");
    NYX_CHECK(!sf.suspiciousCommands.empty(), "Expected vssadmin command extraction");
    NYX_CHECK(!sf.cryptoOrRansomTerms.empty(), "Expected ransom string extraction");

    // Synthetic ScanResult with Injection + Keylogger API combinations
    ScanResult sr;
    sr.scanCompleted = true;
    sr.metadata.fileName = L"sample.exe";
    sr.metadata.fileSize = 4096;
    sr.pe.isValidPe = true;
    sr.strings = sf;
    PeImportDll k32;
    k32.dllName = "KERNEL32.dll";
    k32.functions = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"};
    PeImportDll u32;
    u32.dllName = "USER32.dll";
    u32.functions = {"SetWindowsHookExW", "GetAsyncKeyState", "GetForegroundWindow"};
    sr.pe.imports = {k32, u32};

    DetectionEngine engine;
    engine.Evaluate(sr, DetectionEngine::GetBuiltInSignatures());
    NYX_CHECK(sr.riskLevel == RiskLevel::High, "Expected HIGH risk for multiple strong heuristic combos");
    NYX_CHECK(sr.riskScore >= 65, "Expected riskScore >= 65");
    NYX_CHECK(sr.summaryVerdict.find("not") != std::string::npos || sr.technicalReportText.find("DO NOT constitute") != std::string::npos,
              "Must include non-proof heuristic disclaimer");
    return true;
}

static bool TestVirusTotalJsonParser() {
    const std::string sample = R"({
      "data": {
        "id": "abcdef",
        "attributes": {
          "reputation": -42,
          "last_analysis_date": 1700000000,
          "total_votes": {"harmless": 1, "malicious": 19},
          "last_analysis_stats": {"malicious": 12, "suspicious": 2, "undetected": 50, "harmless": 0, "timeout": 0},
          "last_analysis_results": {
            "EngineA": {"category": "malicious", "result": "Trojan.Win32.Generic"},
            "EngineB": {"category": "undetected", "result": null}
          }
        }
      }
    })";
    VirusTotalResult vt = VirusTotalClient::ParseFileReportJson(sample);
    NYX_CHECK(vt.found && !vt.errorOccurred, "VT JSON parse should succeed");
    NYX_CHECK(vt.maliciousCount == 12 && vt.suspiciousCount == 2 && vt.totalEngines == 64, "VT counts mismatch");
    NYX_CHECK(vt.communityReputation == -42, "VT community reputation mismatch");
    NYX_CHECK(vt.engineResults.size() == 2 && vt.engineResults[0].engineName == "EngineA", "VT engine sorting mismatch");
    return true;
}

static bool TestSelfAndSystemScanAndQuarantine() {
    // 1. Scan Windows kernel32.dll (should be valid PE + trusted signature)
    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring k32Path = std::wstring(sysDir) + L"\\kernel32.dll";

    AppSettings cfg;
    ScanResult k32Res = ScannerService::ScanFileSync(k32Path, cfg, DetectionEngine::GetBuiltInSignatures());
    NYX_CHECK(k32Res.scanCompleted && k32Res.pe.isValidPe, "kernel32.dll should scan cleanly");
    NYX_CHECK(k32Res.signature.isSigned && k32Res.signature.isTrusted, "kernel32.dll should verify as trusted signature");
    NYX_CHECK(k32Res.sha256.size() == 64, "SHA256 must be 64 hex chars");

    // 2. Scan EICAR test string in temp file + Quarantine & Restore roundtrip
    wchar_t tmpDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring eicarPath = std::wstring(tmpDir) + L"nyx404_eicar_test.bin";
    const std::string eicarStr = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    NYX_CHECK(WriteAllTextUtf8(eicarPath, eicarStr), "Failed writing temporary EICAR test file");

    ScanResult eicarRes = ScannerService::ScanFileSync(eicarPath, cfg, DetectionEngine::GetBuiltInSignatures());
    NYX_CHECK(eicarRes.scanCompleted, "EICAR scan failed");
    NYX_CHECK(eicarRes.riskLevel == RiskLevel::High, "EICAR should trigger HIGH via built-in signature");

    QuarantineEntry qEntry;
    std::string err;
    NYX_CHECK(QuarantineManager::QuarantineFile(eicarRes, qEntry, err), ("Quarantine failed: " + err).c_str());
    NYX_CHECK(GetFileAttributesW(eicarPath.c_str()) == INVALID_FILE_ATTRIBUTES, "Original file should be moved to vault");
    NYX_CHECK(QuarantineManager::RestoreEntry(qEntry.id, true, err), ("Restore failed: " + err).c_str());
    NYX_CHECK(GetFileAttributesW(eicarPath.c_str()) != INVALID_FILE_ATTRIBUTES, "File should be restored");

    DeleteFileW(eicarPath.c_str());
    return true;
}

static bool TestSelfBinaryAndExports() {
    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring dir(exePath);
    size_t slash = dir.find_last_of(L"\\/");
    std::wstring guiExe = (slash != std::wstring::npos ? dir.substr(0, slash + 1) : L"") + L"NYX404Scanner.exe";

    NYX_CHECK(RealtimeMonitor::IsMonitoredExecutableExtension(L"C:\\tmp\\foo.EXE"), "EXE extension check failed");
    NYX_CHECK(RealtimeMonitor::IsMonitoredExecutableExtension(L"C:\\tmp\\bar.dll"), "DLL extension check failed");
    NYX_CHECK(!RealtimeMonitor::IsMonitoredExecutableExtension(L"C:\\tmp\\notes.txt"), "TXT should not be monitored");

    if (GetFileAttributesW(guiExe.c_str()) != INVALID_FILE_ATTRIBUTES) {
        AppSettings cfg;
        ScanResult self = ScannerService::ScanFileSync(guiExe, cfg, DetectionEngine::GetBuiltInSignatures());
        NYX_CHECK(self.scanCompleted && self.pe.isValidPe && self.pe.is64Bit, "NYX404Scanner.exe PE64 scan failed");
        NYX_CHECK(self.metadata.companyName == "NYX404 Security Lab", "VersionInfo CompanyName mismatch");
        NYX_CHECK(!self.pe.imports.empty(), "Expected PE import descriptors on NYX404Scanner.exe");

        std::string jsonOut = DetectionEngine::ExportScanResultJson(self);
        auto parsed = JsonValue::Parse(jsonOut);
        NYX_CHECK(parsed.has_value() && parsed->GetString("sha256") == self.sha256, "JSON report export roundtrip failed");
        std::string htmlOut = DetectionEngine::ExportScanResultHtml(self);
        NYX_CHECK(htmlOut.find("NYX404 Security Scanner Report") != std::string::npos, "HTML report export failed");
    }
    return true;
}

static bool TestAbuseChJsonParsers() {
    const std::string mbJson = R"({
      "query_status": "ok",
      "data": [{
        "sha256_hash": "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d",
        "file_type": "exe",
        "signature": "RedLineStealer",
        "first_seen": "2025-11-01 10:00:00",
        "tags": ["exe", "RedLine"]
      }]
    })";
    const std::string tfJson = R"({
      "query_status": "ok",
      "data": [{
        "malware_printable": "RedLine Stealer",
        "threat_type": "payload_delivery",
        "confidence_level": 90,
        "first_seen": "2025-11-01 10:05:00"
      }]
    })";
    AbuseChResult ac;
    ac.queried = true;
    AbuseChClient::ParseMalwareBazaarJson(mbJson, ac);
    AbuseChClient::ParseThreatFoxJson(tfJson, ac);
    NYX_CHECK(ac.malwareBazaarFound && ac.threatFoxFound, "Both abuse.ch parsers should detect match");
    NYX_CHECK(ac.signatureFamily == "RedLineStealer", "Malware family mismatch");
    NYX_CHECK(ac.confidenceLevel == 90, "ThreatFox confidence mismatch");
    return true;
}

int main() {
    int passed = 0;
    int total = 7;
    if (TestCryptoAndEntropy()) ++passed;
    if (TestMalformedPeSafety()) ++passed;
    if (TestStringsAndHeuristics()) ++passed;
    if (TestVirusTotalJsonParser()) ++passed;
    if (TestSelfAndSystemScanAndQuarantine()) ++passed;
    if (TestSelfBinaryAndExports()) ++passed;
    if (TestAbuseChJsonParsers()) ++passed;

    std::cout << "NYX404 Core Tests: " << passed << "/" << total << " passed.\n";
    return (passed == total) ? 0 : 1;
}
