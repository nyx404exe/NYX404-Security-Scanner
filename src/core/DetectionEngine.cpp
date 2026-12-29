#include "core/DetectionEngine.h"
#include "core/Utils.h"

#include <windows.h>
#include <algorithm>
#include <cstring>
#include <sstream>
#include <unordered_set>

namespace nyx {

namespace {

std::unordered_set<std::string> CollectAllImportsLower(const PeInfo& pe) {
    std::unordered_set<std::string> set;
    for (const auto& dll : pe.imports) {
        for (const auto& fn : dll.functions) {
            set.insert(ToLowerAscii(fn));
        }
    }
    return set;
}

bool HasAny(const std::unordered_set<std::string>& set, std::initializer_list<const char*> names) {
    for (const char* n : names) {
        if (set.count(n) > 0) return true;
    }
    return false;
}

int CountMatches(const std::unordered_set<std::string>& set, std::initializer_list<const char*> names) {
    int c = 0;
    for (const char* n : names) {
        if (set.count(n) > 0) ++c;
    }
    return c;
}

// --- Rule 1: Local SHA256 Signature & Integrity Rule ---
class LocalHashRule final : public IDetectionRule {
public:
    std::string Name() const override { return "Local Threat Signature Matcher"; }

    void Evaluate(const ScanResult& ctx, const std::vector<LocalSignature>& signatures, std::vector<DetectionIndicator>& out) const override {
        if (ctx.sha256.empty()) return;
        std::string shaLow = ToLowerAscii(ctx.sha256);
        for (const auto& sig : signatures) {
            if (!sig.sha256.empty() && ToLowerAscii(sig.sha256) == shaLow) {
                DetectionIndicator ind;
                ind.id = sig.id.empty() ? "SIG-SHA256" : sig.id;
                ind.title = "Local Threat Signature Match: " + sig.name;
                ind.description = sig.description.empty()
                    ? "File SHA256 matches an entry in the local threat intelligence database."
                    : sig.description;
                ind.evidence = "SHA256=" + ctx.sha256;
                ind.category = sig.category;
                ind.severity = sig.severity;
                ind.scoreWeight = 85;
                ind.isSignatureMatch = true;
                out.push_back(std::move(ind));
            }
        }
    }
};

// --- Rule 2: PE Structure, Sections, Entropy & Integrity Rule ---
class PeStructureRule final : public IDetectionRule {
public:
    std::string Name() const override { return "PE Structure & Entropy Analyzer"; }

    void Evaluate(const ScanResult& ctx, const std::vector<LocalSignature>&, std::vector<DetectionIndicator>& out) const override {
        const auto& pe = ctx.pe;

        // Check extension spoofing / RTLO
        std::string fnameUtf8 = WideToUtf8(ctx.metadata.fileName);
        if (fnameUtf8.find("\xE2\x80\xAE") != std::string::npos) {
            out.push_back({
                "STRUC-RTLO",
                "Unicode Right-to-Left Override (RTLO) in Filename",
                "Filename contains Unicode RTLO character often used to disguise executable extensions.",
                fnameUtf8,
                IndicatorCategory::Trojan,
                IndicatorSeverity::High,
                35,
                false
            });
        }
        std::string fnameLow = ToLowerAscii(fnameUtf8);
        static const char* kDecoys[] = {".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".xlsx.exe"};
        for (const char* d : kDecoys) {
            if (fnameLow.find(d) != std::string::npos) {
                out.push_back({
                    "STRUC-DOUBLE-EXT",
                    "Deceptive Double File Extension",
                    "Executable uses a decoy document/image extension before .exe.",
                    fnameUtf8,
                    IndicatorCategory::Trojan,
                    IndicatorSeverity::High,
                    30,
                    false
                });
                break;
            }
        }

        if (!pe.isValidPe) {
            if (pe.isMalformed) {
                out.push_back({
                    "PE-MALFORMED",
                    "Malformed PE Header",
                    "File has an executable extension or MZ header but contains invalid/corrupted PE structures.",
                    pe.structuralNotes.empty() ? "Invalid PE header" : pe.structuralNotes.front(),
                    IndicatorCategory::Integrity,
                    IndicatorSeverity::Medium,
                    25,
                    false
                });
            }
            return;
        }

        if (pe.isTruncated) {
            out.push_back({
                "PE-TRUNCATED",
                "Truncated PE Structure",
                "Section or header offsets extend beyond the actual file size on disk.",
                "File may be corrupted, partially downloaded, or intentionally malformed.",
                IndicatorCategory::Integrity,
                IndicatorSeverity::Medium,
                22,
                false
            });
        }

        if (pe.headerCheckSum != 0 && !pe.checkSumValid && pe.computedCheckSum != 0) {
            out.push_back({
                "PE-CHECKSUM",
                "PE Header Checksum Mismatch",
                "Optional header checksum does not match computed image checksum (common in patched/tampered binaries).",
                "Header=0x" + std::to_string(pe.headerCheckSum) + " Computed=0x" + std::to_string(pe.computedCheckSum),
                IndicatorCategory::Integrity,
                IndicatorSeverity::Low,
                10,
                false
            });
        }

        if (pe.tlsCallbackCount > 0) {
            out.push_back({
                "PE-TLS-CALLBACK",
                "TLS Callbacks Present",
                "Executable registers Thread Local Storage (TLS) callbacks, which execute before the main entry point (used by some protectors and anti-analysis tricks).",
                "TLS callbacks count: " + std::to_string(pe.tlsCallbackCount),
                IndicatorCategory::SuspiciousCode,
                IndicatorSeverity::Low,
                10,
                false
            });
        }

        if (pe.overlaySize > 512ULL * 1024ULL && !ctx.signature.isTrusted) {
            out.push_back({
                "PE-OVERLAY",
                "Large Unsigned PE Overlay",
                "Significant data is appended past the end of defined PE sections without a trusted signature.",
                "Overlay size: " + FormatFileSize(pe.overlaySize),
                IndicatorCategory::SuspiciousCode,
                IndicatorSeverity::Low,
                10,
                false
            });
        }

        if (!pe.hasAslr || !pe.hasDep) {
            out.push_back({
                "PE-NO-MITIGATIONS",
                "Missing Exploit Mitigations (ASLR/DEP)",
                "Binary lacks modern memory protection flags (DYNAMIC_BASE and/or NX_COMPAT).",
                std::string("ASLR=") + (pe.hasAslr ? "Yes" : "No") + ", DEP=" + (pe.hasDep ? "Yes" : "No"),
                IndicatorCategory::SuspiciousCode,
                IndicatorSeverity::Info,
                4,
                false
            });
        }

        int wxCount = 0;
        int packedSecCount = 0;
        for (const auto& sec : pe.sections) {
            if (sec.isExecutable && sec.isWritable) {
                ++wxCount;
                out.push_back({
                    "SEC-WX",
                    "Writable & Executable Section (" + sec.name + ")",
                    "Section allows both writing and executing code (W^X violation), frequently seen in self-modifying code, packers, or shellcode stubs.",
                    sec.suspicionReason,
                    IndicatorCategory::SuspiciousCode,
                    IndicatorSeverity::Medium,
                    18,
                    false
                });
            } else if (sec.isSuspicious) {
                ++packedSecCount;
                out.push_back({
                    "SEC-ANOMALY",
                    "Suspicious PE Section (" + sec.name + ")",
                    sec.suspicionReason,
                    "Entropy=" + std::to_string(sec.entropy).substr(0, 4) + ", RawSize=" + std::to_string(sec.rawDataSize),
                    IndicatorCategory::SuspiciousCode,
                    IndicatorSeverity::Low,
                    12,
                    false
                });
            }
        }

        if (ctx.entropy.likelyPacked) {
            out.push_back({
                "ENTROPY-PACKED",
                "High Entropy / Packed Binary Indicator",
                "High Shannon entropy combined with section/import profile suggests obfuscation, compression, or encryption.",
                "Overall=" + std::to_string(ctx.entropy.overallEntropy).substr(0, 4) +
                ", MaxSection=" + std::to_string(ctx.entropy.maxSectionEntropy).substr(0, 4),
                IndicatorCategory::SuspiciousCode,
                IndicatorSeverity::Medium,
                18,
                false
            });
        } else if (ctx.entropy.hasHighEntropy) {
            out.push_back({
                "ENTROPY-HIGH",
                "Elevated File Entropy",
                "Portions of the binary exhibit high randomness (may indicate compressed resources, installers, or encryption).",
                "Overall=" + std::to_string(ctx.entropy.overallEntropy).substr(0, 4),
                IndicatorCategory::SuspiciousCode,
                IndicatorSeverity::Low,
                8,
                false
            });
        }

        if (!pe.entryPointSection.empty()) {
            std::string epLow = ToLowerAscii(pe.entryPointSection);
            if (epLow != ".text" && epLow != "code" && !pe.isDotNet && epLow != "init" && epLow != "page") {
                out.push_back({
                    "PE-EP-SECTION",
                    "Unusual Entry Point Section",
                    "Execution entry point resides outside standard .text code section.",
                    "EntryPoint section: " + pe.entryPointSection,
                    IndicatorCategory::SuspiciousCode,
                    IndicatorSeverity::Medium,
                    15,
                    false
                });
            }
        }

        // Signature / Integrity checks
        if (ctx.signature.isSigned && !ctx.signature.isTrusted) {
            IndicatorSeverity sev = IndicatorSeverity::Medium;
            int weight = 20;
            if (ctx.signature.winTrustError == static_cast<uint32_t>(TRUST_E_BAD_DIGEST) ||
                ctx.signature.isRevoked ||
                ctx.signature.winTrustError == static_cast<uint32_t>(TRUST_E_EXPLICIT_DISTRUST)) {
                sev = IndicatorSeverity::High;
                weight = 38;
            }
            out.push_back({
                "SIG-UNTRUSTED",
                "Digital Signature Invalid or Untrusted",
                "File carries an Authenticode signature that failed Windows trust verification.",
                ctx.signature.statusText,
                IndicatorCategory::Integrity,
                sev,
                weight,
                false
            });
        }
    }
};

// --- Rule 3: Suspicious API Combination Rule ---
class ApiBehaviorRule final : public IDetectionRule {
public:
    std::string Name() const override { return "Suspicious API Combination Analyzer"; }

    void Evaluate(const ScanResult& ctx, const std::vector<LocalSignature>&, std::vector<DetectionIndicator>& out) const override {
        if (!ctx.pe.isValidPe) return;
        auto apis = CollectAllImportsLower(ctx.pe);
        if (apis.empty()) return;

        // 1. Process Injection / Hollowing
        bool hasAlloc = HasAny(apis, {"virtualallocex", "virtualalloc", "ntallocatevirtualmemory"});
        bool hasWrite = HasAny(apis, {"writeprocessmemory", "ntwritevirtualmemory", "ntmapviewofsection"});
        bool hasRemoteExec = HasAny(apis, {"createremotethread", "createremotethreadex", "ntcreatethreadex", "queueuserapc", "ntqueueapcthread", "setthreadcontext", "rtlcreateuserthread"});
        if (hasAlloc && hasWrite && hasRemoteExec) {
            out.push_back({
                "API-INJECTION",
                "Process Injection / Remote Thread API Combination",
                "Imports APIs capable of allocating memory, writing to another process, and starting remote execution.",
                "VirtualAllocEx/WriteProcessMemory + CreateRemoteThread/QueueUserAPC",
                IndicatorCategory::Trojan,
                IndicatorSeverity::High,
                28,
                false
            });
        } else if (HasAny(apis, {"ntunmapviewofsection", "zwunmapviewofsection"}) && HasAny(apis, {"createprocessa", "createprocessw"})) {
            out.push_back({
                "API-HOLLOWING",
                "Process Hollowing API Pattern",
                "Combines process creation with section unmapping APIs used in process hollowing techniques.",
                "CreateProcess + NtUnmapViewOfSection",
                IndicatorCategory::Trojan,
                IndicatorSeverity::High,
                26,
                false
            });
        }

        // 2. Keylogger Indicators
        bool hasHook = HasAny(apis, {"setwindowshookexa", "setwindowshookexw"});
        bool hasKeyPoll = HasAny(apis, {"getasynckeystate", "getkeystate", "getkeyboardstate"});
        bool hasWindowInfo = HasAny(apis, {"getforegroundwindow", "getwindowtexta", "getwindowtextw"});
        if ((hasHook && hasKeyPoll) || (hasKeyPoll && hasWindowInfo)) {
            out.push_back({
                "API-KEYLOGGER",
                "Keystroke Monitoring API Combination",
                "Imports keyboard state/hook APIs alongside foreground window title inspection.",
                "SetWindowsHookEx / GetAsyncKeyState + GetForegroundWindow",
                IndicatorCategory::Keylogger,
                IndicatorSeverity::High,
                25,
                false
            });
        }

        // 3. Spyware / Screen & Clipboard Capture
        bool hasScreen = HasAny(apis, {"bitblt", "createcompatiblebitmap"}) && HasAny(apis, {"getdc", "getwindowdc"});
        bool hasClip = HasAny(apis, {"openclipboard", "getclipboarddata"});
        if (hasScreen && hasClip) {
            out.push_back({
                "API-SPYWARE",
                "Screen & Clipboard Capture APIs",
                "Combines screen bitmap capture with clipboard data access.",
                "BitBlt/GetDC + OpenClipboard/GetClipboardData",
                IndicatorCategory::Spyware,
                IndicatorSeverity::Medium,
                18,
                false
            });
        }

        // 4. Ransomware Indicators (Crypto + Enumeration + Deletion)
        bool hasCrypto = HasAny(apis, {"cryptencrypt", "bcryptencrypt", "cryptacquirecontexta", "cryptacquirecontextw"});
        bool hasEnum = HasAny(apis, {"findfirstfilea", "findfirstfilew"}) && HasAny(apis, {"findnextfilea", "findnextfilew"});
        bool hasDelete = HasAny(apis, {"deletefilea", "deletefilew", "movefileexa", "movefileexw"});
        if (hasCrypto && hasEnum && hasDelete) {
            out.push_back({
                "API-RANSOM",
                "File Enumeration + Cryptography + Deletion APIs",
                "Imports filesystem traversal, deletion, and symmetric/crypto APIs together.",
                "FindFirstFile/FindNextFile + CryptEncrypt/BCryptEncrypt + DeleteFile",
                IndicatorCategory::Ransomware,
                IndicatorSeverity::Medium,
                22,
                false
            });
        }

        // 5. Network / Downloader + Execution
        bool hasNet = HasAny(apis, {"internetopena", "internetopenw", "internetopenurla", "internetopenurlw",
                                    "urldownloadtofilea", "urldownloadtofilew", "winhttpopen", "wsastartup", "wsasocketa", "wsasocketw"});
        bool hasExec = HasAny(apis, {"createprocessa", "createprocessw", "shellexecutea", "shellexecutew", "winexec"});
        if (HasAny(apis, {"urldownloadtofilea", "urldownloadtofilew"}) && hasExec) {
            out.push_back({
                "API-DOWNLOADER",
                "File Download & Execution Pattern",
                "Imports URLDownloadToFile alongside process execution APIs.",
                "URLDownloadToFile + CreateProcess/ShellExecute",
                IndicatorCategory::NetworkBehavior,
                IndicatorSeverity::High,
                24,
                false
            });
        } else if (hasNet && hasExec) {
            out.push_back({
                "API-NET-EXEC",
                "Network Communication + Process Execution",
                "Combines network client/socket APIs with process launch capability.",
                "WinINet/WinHTTP/Winsock + CreateProcess/ShellExecute",
                IndicatorCategory::NetworkBehavior,
                IndicatorSeverity::Low,
                10,
                false
            });
        }

        // 6. Persistence via Registry / Services
        bool hasRegWrite = HasAny(apis, {"regsetvalueexa", "regsetvalueexw", "regcreatekeyexa", "regcreatekeyexw"});
        bool hasService = HasAny(apis, {"createservicea", "createservicew", "changeserviceconfigw"});
        if (hasService) {
            out.push_back({
                "API-PERSIST-SVC",
                "Windows Service Creation/Modification APIs",
                "Capable of installing or modifying Windows services for persistence or privilege elevation.",
                "CreateService / ChangeServiceConfig",
                IndicatorCategory::Persistence,
                IndicatorSeverity::Low,
                10,
                false
            });
        } else if (hasRegWrite && !ctx.strings.registryKeys.empty()) {
            out.push_back({
                "API-PERSIST-REG",
                "Registry Modification + Autorun Key References",
                "Imports registry write APIs and contains autorun/service registry path strings.",
                ctx.strings.registryKeys.front(),
                IndicatorCategory::Persistence,
                IndicatorSeverity::Medium,
                16,
                false
            });
        }

        // 7. Anti-Debug / Privilege Escalation
        int antiDbg = CountMatches(apis, {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess"});
        if (antiDbg >= 2) {
            out.push_back({
                "API-ANTIDEBUG",
                "Multiple Anti-Debugging APIs",
                "Queries multiple debugger-detection interfaces.",
                "IsDebuggerPresent / CheckRemoteDebuggerPresent / NtQueryInformationProcess",
                IndicatorCategory::SuspiciousCode,
                IndicatorSeverity::Low,
                10,
                false
            });
        }
        if (HasAny(apis, {"minidumpwritedump", "lsaretriveprivatedata", "lsaretrieveprivatedata"})) {
            out.push_back({
                "API-CREDDUMP",
                "Memory Dump / Credential Access API",
                "Imports MiniDumpWriteDump or LSA secret access APIs.",
                "MiniDumpWriteDump / LsaRetrievePrivateData",
                IndicatorCategory::Spyware,
                IndicatorSeverity::Medium,
                20,
                false
            });
        }
    }
};

// --- Rule 4: Embedded Strings Behavior Rule ---
class StringBehaviorRule final : public IDetectionRule {
public:
    std::string Name() const override { return "Embedded Strings Behavioral Analyzer"; }

    void Evaluate(const ScanResult& ctx, const std::vector<LocalSignature>&, std::vector<DetectionIndicator>& out) const override {
        const auto& st = ctx.strings;

        if (!st.cryptoOrRansomTerms.empty()) {
            out.push_back({
                "STR-RANSOM",
                "Ransomware / Shadow Copy Tampering Strings",
                "Embedded strings include ransom-note terminology or shadow copy/recovery references.",
                st.cryptoOrRansomTerms.front(),
                IndicatorCategory::Ransomware,
                st.cryptoOrRansomTerms.size() >= 2 ? IndicatorSeverity::High : IndicatorSeverity::Medium,
                st.cryptoOrRansomTerms.size() >= 2 ? 28 : 14,
                false
            });
        }

        if (!st.suspiciousCommands.empty()) {
            bool severe = false;
            for (const auto& cmd : st.suspiciousCommands) {
                std::string low = ToLowerAscii(cmd);
                if (low.find("vssadmin delete") != std::string::npos ||
                    low.find("bcdedit") != std::string::npos ||
                    low.find("-encodedcommand") != std::string::npos ||
                    low.find("downloadstring") != std::string::npos) {
                    severe = true;
                    break;
                }
            }
            out.push_back({
                "STR-COMMANDS",
                "Suspicious Shell / Living-off-the-Land Command Strings",
                "Contains command lines referencing PowerShell, shadow copy deletion, or script execution.",
                st.suspiciousCommands.front(),
                severe ? IndicatorCategory::Ransomware : IndicatorCategory::SuspiciousCode,
                severe ? IndicatorSeverity::High : IndicatorSeverity::Medium,
                severe ? 25 : 14,
                false
            });
        }

        if (!st.keyloggerOrSpyTerms.empty()) {
            out.push_back({
                "STR-SPYWARE",
                "Credential / Surveillance Keyword Strings",
                "Contains strings referencing browser credential stores, webhooks, keylogging, or memory dumping.",
                st.keyloggerOrSpyTerms.front(),
                IndicatorCategory::Spyware,
                IndicatorSeverity::Medium,
                16,
                false
            });
        }

        for (const auto& u : st.urls) {
            std::string low = ToLowerAscii(u);
            if (low.find(".onion") != std::string::npos || low.find("discord.com/api/webhooks") != std::string::npos) {
                out.push_back({
                    "STR-EXFIL-URL",
                    "Suspicious Exfiltration / Anonymized URL",
                    "Contains Tor (.onion) or Discord webhook URL often abused for C2 or exfiltration.",
                    u,
                    IndicatorCategory::NetworkBehavior,
                    IndicatorSeverity::High,
                    24,
                    false
                });
                break;
            }
        }
    }
};

// --- Rule 5: VirusTotal Threat Intelligence Rule ---
class VirusTotalRule final : public IDetectionRule {
public:
    std::string Name() const override { return "VirusTotal Threat Intelligence"; }

    void Evaluate(const ScanResult& ctx, const std::vector<LocalSignature>&, std::vector<DetectionIndicator>& out) const override {
        const auto& vt = ctx.virusTotal;
        if (!vt.queried || !vt.found) return;

        if (vt.maliciousCount > 0) {
            IndicatorSeverity sev = vt.maliciousCount >= 5 ? IndicatorSeverity::Critical : IndicatorSeverity::High;
            int weight = std::min(75, 25 + vt.maliciousCount * 6);
            out.push_back({
                "VT-DETECTION",
                "VirusTotal Engines Flagged File (" + std::to_string(vt.maliciousCount) + "/" + std::to_string(vt.totalEngines) + ")",
                "External VirusTotal reputation lookup reported malicious detections for this SHA256.",
                "Malicious=" + std::to_string(vt.maliciousCount) + ", Suspicious=" + std::to_string(vt.suspiciousCount),
                IndicatorCategory::Virus,
                sev,
                weight,
                true
            });
        } else if (vt.suspiciousCount > 0) {
            out.push_back({
                "VT-SUSPICIOUS",
                "VirusTotal Suspicious Reputation (" + std::to_string(vt.suspiciousCount) + " engines)",
                "Some VirusTotal engines marked this hash as suspicious.",
                "Suspicious=" + std::to_string(vt.suspiciousCount),
                IndicatorCategory::Pup,
                IndicatorSeverity::Medium,
                18,
                false
            });
        }
    }
};

// --- Rule 6: abuse.ch (MalwareBazaar & ThreatFox) Threat Intelligence Rule ---
class AbuseChRule final : public IDetectionRule {
public:
    std::string Name() const override { return "abuse.ch MalwareBazaar & ThreatFox"; }

    void Evaluate(const ScanResult& ctx, const std::vector<LocalSignature>&, std::vector<DetectionIndicator>& out) const override {
        const auto& ac = ctx.abuseCh;
        if (!ac.queried) return;
        if (ac.malwareBazaarFound) {
            out.push_back({
                "ABUSECH-MB",
                "MalwareBazaar Known Malware Sample" + (ac.signatureFamily.empty() ? "" : (": " + ac.signatureFamily)),
                "SHA256 matched an active malware sample cataloged in abuse.ch MalwareBazaar.",
                "FirstSeen=" + ac.firstSeenUtc + (ac.fileType.empty() ? "" : (" | Type=" + ac.fileType)),
                IndicatorCategory::Virus,
                IndicatorSeverity::Critical,
                85,
                true
            });
        }
        if (ac.threatFoxFound) {
            out.push_back({
                "ABUSECH-TF",
                "ThreatFox IOC Match" + (ac.signatureFamily.empty() ? "" : (": " + ac.signatureFamily)),
                "SHA256 matched a threat indicator in abuse.ch ThreatFox.",
                "Confidence=" + std::to_string(ac.confidenceLevel) + "% | Threat=" + ac.threatType,
                IndicatorCategory::Trojan,
                IndicatorSeverity::Critical,
                80,
                true
            });
        }
    }
};

} // namespace

DetectionEngine::DetectionEngine() {
    rules_.push_back(std::make_unique<LocalHashRule>());
    rules_.push_back(std::make_unique<PeStructureRule>());
    rules_.push_back(std::make_unique<ApiBehaviorRule>());
    rules_.push_back(std::make_unique<StringBehaviorRule>());
    rules_.push_back(std::make_unique<VirusTotalRule>());
    rules_.push_back(std::make_unique<AbuseChRule>());
}

std::vector<LocalSignature> DetectionEngine::GetBuiltInSignatures() {
    // Includes industry-standard harmless EICAR test signatures and known test hashes
    return {
        {
            "NYX-SIG-EICAR-01",
            "EICAR-Standard-AntiVirus-Test-File",
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "",
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            IndicatorCategory::Virus,
            IndicatorSeverity::Critical,
            "Standard EICAR antivirus test pattern (benign verification artifact).",
            true
        },
        {
            "NYX-SIG-HEUR-SHELLCODE-NOP",
            "Suspicious Long NOP-Sled + Egg Pattern",
            "",
            "90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90",
            "",
            IndicatorCategory::SuspiciousCode,
            IndicatorSeverity::Medium,
            "Long 16-byte x86 NOP sled signature sometimes associated with shellcode buffers.",
            true
        },
        {
            "NYX-SIG-MIMIKATZ-STR",
            "Credential Dumper Artifact (Gentilkiwi/Mimikatz)",
            "",
            "",
            "gentilkiwi",
            IndicatorCategory::Spyware,
            IndicatorSeverity::Critical,
            "Known credential dumping tool author marker embedded in binary.",
            true
        }
    };
}

void DetectionEngine::ScanLocalBytePatterns(
    const std::wstring& filePath,
    const std::vector<LocalSignature>& signatures,
    std::vector<DetectionIndicator>& outMatches) {
    // Read up to 32 MB for local pattern scan
    std::vector<uint8_t> data;
    if (!ReadAllBytes(filePath, data, 32ULL * 1024ULL * 1024ULL) || data.empty()) return;

    for (const auto& sig : signatures) {
        std::vector<uint8_t> pattern;
        if (!sig.hexPattern.empty()) {
            if (!HexToBytes(sig.hexPattern, pattern) || pattern.empty()) continue;
        } else if (!sig.asciiMarker.empty()) {
            pattern.assign(sig.asciiMarker.begin(), sig.asciiMarker.end());
        } else {
            continue;
        }

        auto it = std::search(data.begin(), data.end(), pattern.begin(), pattern.end());
        if (it != data.end()) {
            size_t offset = static_cast<size_t>(std::distance(data.begin(), it));
            DetectionIndicator ind;
            ind.id = sig.id.empty() ? "SIG-BYTE" : sig.id;
            ind.title = "Local Byte Signature Match: " + sig.name;
            ind.description = sig.description.empty()
                ? "Matched byte/ASCII pattern from local signature database."
                : sig.description;
            ind.evidence = "Matched at file offset 0x" + BytesToHex(reinterpret_cast<const uint8_t*>(&offset), sizeof(uint32_t), true);
            {
                char offBuf[64];
                std::snprintf(offBuf, sizeof(offBuf), "Matched at file offset 0x%zX", offset);
                ind.evidence = offBuf;
            }
            ind.category = sig.category;
            ind.severity = sig.severity;
            ind.scoreWeight = (sig.severity == IndicatorSeverity::Critical) ? 80 : 35;
            ind.isSignatureMatch = true;
            outMatches.push_back(std::move(ind));
        }
    }
}

void DetectionEngine::Evaluate(ScanResult& result, const std::vector<LocalSignature>& localSignatures) const {
    if (!result.scanCompleted && !result.errorMessage.empty()) {
        result.riskLevel = RiskLevel::Unknown;
        result.riskScore = 0;
        result.summaryVerdict = "Insufficient analysis data: " + result.errorMessage;
        result.technicalReportText = GenerateTechnicalReportText(result);
        return;
    }

    for (const auto& rule : rules_) {
        rule->Evaluate(result, localSignatures, result.indicators);
    }

    // Deduplicate indicators by ID
    std::vector<DetectionIndicator> deduped;
    std::unordered_set<std::string> seenIds;
    for (auto& ind : result.indicators) {
        std::string key = ind.id + "|" + ind.title;
        if (seenIds.insert(key).second) {
            deduped.push_back(std::move(ind));
        }
    }
    result.indicators = std::move(deduped);

    int rawScore = 0;
    bool hasConfirmedSig = false;
    for (const auto& ind : result.indicators) {
        rawScore += ind.scoreWeight;
        if (ind.isSignatureMatch && ind.severity >= IndicatorSeverity::High) {
            hasConfirmedSig = true;
        }
    }

    // Mitigating trust adjustment for validly signed, trusted executables without signature/VT detections
    if (result.signature.isSigned && result.signature.isTrusted && !hasConfirmedSig) {
        rawScore = std::max(0, rawScore / 2 - 8);
    }

    result.riskScore = std::clamp(rawScore, 0, 100);

    if (result.metadata.fileSize == 0) {
        result.riskLevel = RiskLevel::Unknown;
        result.summaryVerdict = "UNKNOWN: Empty file provides insufficient analysis data.";
    } else if (hasConfirmedSig || result.riskScore >= 65) {
        result.riskLevel = RiskLevel::High;
        result.summaryVerdict = hasConfirmedSig
            ? "HIGH RISK: Matched local or VirusTotal threat intelligence signature."
            : "HIGH RISK: Multiple strong heuristic/structural risk indicators detected (not proof of malice; review technical report).";
    } else if (result.riskScore >= 30) {
        result.riskLevel = RiskLevel::Medium;
        result.summaryVerdict = "MEDIUM RISK: Multiple unusual structural or behavioral indicators observed (heuristic assessment, not definitive proof).";
    } else if (result.riskScore >= 8 || !result.indicators.empty()) {
        result.riskLevel = RiskLevel::Low;
        result.summaryVerdict = "LOW RISK: Minor informational or heuristic indicators observed; no high-confidence threat signatures found.";
    } else {
        result.riskLevel = RiskLevel::Clean;
        result.summaryVerdict = "CLEAN: No suspicious indicators or threat signatures detected.";
    }

    result.technicalReportText = GenerateTechnicalReportText(result);
}

std::string DetectionEngine::GenerateTechnicalReportText(const ScanResult& r) {
    std::ostringstream out;
    out << "========================================================================\n";
    out << "  NYX404 SECURITY SCANNER - TECHNICAL ANALYSIS REPORT\n";
    out << "========================================================================\n";
    out << "Scan ID        : " << r.scanId << "\n";
    out << "Timestamp      : " << r.scannedAtUtc << "\n";
    out << "Duration       : " << static_cast<int>(r.scanDurationMs) << " ms\n";
    out << "Risk Level     : " << RiskLevelToString(r.riskLevel) << " (Score: " << r.riskScore << "/100)\n";
    out << "Verdict        : " << r.summaryVerdict << "\n\n";
    out << "DISCLAIMER: Heuristic, API, entropy, and string indicators highlight\n";
    out << "potential capabilities or structural anomalies and DO NOT constitute\n";
    out << "definitive proof that a file is malicious.\n\n";

    out << "--- [1] FILE & HASH INFORMATION ----------------------------------------\n";
    out << "File Name      : " << WideToUtf8(r.metadata.fileName) << "\n";
    out << "File Location  : " << WideToUtf8(r.metadata.filePath) << "\n";
    out << "File Size      : " << FormatFileSize(r.metadata.fileSize) << "\n";
    out << "SHA256         : " << (r.sha256.empty() ? "N/A" : r.sha256) << "\n";
    out << "MD5            : " << (r.md5.empty() ? "N/A" : r.md5) << "\n";
    out << "Created (UTC)  : " << r.metadata.createdUtc << "\n";
    out << "Modified (UTC) : " << r.metadata.modifiedUtc << "\n";
    if (!r.metadata.companyName.empty()) out << "Company        : " << r.metadata.companyName << "\n";
    if (!r.metadata.productName.empty()) out << "Product        : " << r.metadata.productName << "\n";
    if (!r.metadata.fileDescription.empty()) out << "Description    : " << r.metadata.fileDescription << "\n";
    if (!r.metadata.fileVersion.empty()) out << "Version        : " << r.metadata.fileVersion << "\n";
    if (!r.metadata.originalFilename.empty()) out << "Original Name  : " << r.metadata.originalFilename << "\n";
    out << "\n";

    out << "--- [2] DIGITAL SIGNATURE & CERTIFICATE --------------------------------\n";
    out << "Status         : " << (r.signature.checked ? r.signature.statusText : "Not Checked") << "\n";
    if (r.signature.isSigned && !r.signature.signer.subject.empty()) {
        out << "Subject        : " << r.signature.signer.subject << "\n";
        out << "Issuer         : " << r.signature.signer.issuer << "\n";
        out << "Serial         : " << r.signature.signer.serialNumber << "\n";
        out << "Thumbprint     : " << r.signature.signer.thumbprint << "\n";
        out << "Valid From     : " << r.signature.signer.notBefore << "\n";
        out << "Valid To       : " << r.signature.signer.notAfter << "\n";
    }
    out << "\n";

    out << "--- [3] PE HEADER & ENTROPY ANALYSIS -----------------------------------\n";
    if (r.pe.isValidPe) {
        out << "Architecture   : " << r.pe.machineName << (r.pe.is64Bit ? " [PE32+]" : " [PE32]") << "\n";
        out << "Binary Type    : " << (r.pe.isDll ? "DLL" : (r.pe.isDriver ? "Driver" : "Executable"))
            << (r.pe.isDotNet ? " (.NET CLR)" : "") << "\n";
        out << "Subsystem      : " << r.pe.subsystemName << "\n";
        out << "Compiled (UTC) : " << r.pe.compiledUtc << "\n";
        out << "Entry Point    : 0x" << std::hex << r.pe.addressOfEntryPoint << std::dec
            << " (" << (r.pe.entryPointSection.empty() ? "unmapped" : r.pe.entryPointSection) << ")\n";
        out << "Mitigations    : ASLR=" << (r.pe.hasAslr ? "Yes" : "No")
            << " | DEP=" << (r.pe.hasDep ? "Yes" : "No")
            << " | CFG=" << (r.pe.hasCfg ? "Yes" : "No") << "\n";
        out << "TLS Callbacks  : " << r.pe.tlsCallbackCount << "\n";
        out << "Overlay Size   : " << FormatFileSize(r.pe.overlaySize) << "\n";
        if (!r.pe.pdbPath.empty()) out << "Debug PDB      : " << r.pe.pdbPath << "\n";
        out << "Overall Entropy: " << r.entropy.overallEntropy << " (Max Section: " << r.entropy.maxSectionEntropy << ")\n";
        out << "\nSections (" << r.pe.sections.size() << "):\n";
        for (const auto& s : r.pe.sections) {
            out << "  - " << s.name
                << " | VA=0x" << std::hex << s.virtualAddress
                << " VSize=0x" << s.virtualSize
                << " Raw=0x" << s.rawDataSize << std::dec
                << " | Entropy=" << s.entropy
                << " | Flags=" << (s.isReadable ? "R" : "-") << (s.isWritable ? "W" : "-") << (s.isExecutable ? "X" : "-");
            if (s.isSuspicious) out << " [SUSPICIOUS: " << s.suspicionReason << "]";
            out << "\n";
        }
    } else {
        out << "Not a valid PE binary.\n";
    }
    out << "\n";

    out << "--- [4] DETECTION & BEHAVIORAL INDICATORS (" << r.indicators.size() << ") --------------------------\n";
    if (r.indicators.empty()) {
        out << "No suspicious indicators triggered.\n";
    } else {
        for (const auto& ind : r.indicators) {
            out << "  [" << SeverityToString(ind.severity) << "] (" << CategoryToString(ind.category) << ") "
                << ind.title << " [+" << ind.scoreWeight << "]\n"
                << "     Detail  : " << ind.description << "\n"
                << "     Evidence: " << ind.evidence << "\n";
        }
    }
    out << "\n";

    out << "--- [5] IMPORTED DLLs & FLAGGED APIs (" << r.pe.imports.size() << " DLLs) ------------------------\n";
    for (const auto& imp : r.pe.imports) {
        out << "  * " << imp.dllName << (imp.isDelayLoaded ? " [DelayLoad]" : "")
            << " (" << imp.functions.size() << " APIs)";
        if (!imp.flaggedApis.empty()) {
            out << " | Flagged: ";
            for (size_t i = 0; i < imp.flaggedApis.size(); ++i) {
                if (i > 0) out << ", ";
                out << imp.flaggedApis[i];
            }
        }
        out << "\n";
    }
    out << "\n";

    if (r.virusTotal.queried) {
        out << "--- [6] VIRUSTOTAL REPUTATION ------------------------------------------\n";
        if (r.virusTotal.found) {
            out << "Detections     : Malicious=" << r.virusTotal.maliciousCount
                << " | Suspicious=" << r.virusTotal.suspiciousCount
                << " | Undetected=" << r.virusTotal.undetectedCount
                << " | Total=" << r.virusTotal.totalEngines << "\n";
            out << "Reputation     : " << r.virusTotal.communityReputation << "\n";
            out << "Last Analysis  : " << r.virusTotal.scanDateUtc << "\n";
        } else {
            out << "Status         : " << r.virusTotal.errorMessage << "\n";
        }
        out << "\n";
    }

    if (r.abuseCh.queried) {
        out << "--- [7] ABUSE.CH (MALWAREBAZAAR / THREATFOX) ---------------------------\n";
        if (r.abuseCh.malwareBazaarFound || r.abuseCh.threatFoxFound) {
            out << "MalwareBazaar  : " << (r.abuseCh.malwareBazaarFound ? "MATCH" : "Not listed") << "\n";
            out << "ThreatFox      : " << (r.abuseCh.threatFoxFound ? "MATCH" : "Not listed") << "\n";
            if (!r.abuseCh.signatureFamily.empty()) out << "Family         : " << r.abuseCh.signatureFamily << "\n";
            if (!r.abuseCh.firstSeenUtc.empty())    out << "First Seen     : " << r.abuseCh.firstSeenUtc << "\n";
            if (!r.abuseCh.referenceUrl.empty())    out << "Reference      : " << r.abuseCh.referenceUrl << "\n";
        } else {
            out << "Status         : " << r.abuseCh.errorMessage << "\n";
        }
    }

    return out.str();
}

std::string DetectionEngine::ExportScanResultJson(const ScanResult& r) {
    JsonValue root = JsonValue::MakeObject();
    root.objVal["scanId"] = JsonValue::MakeString(r.scanId);
    root.objVal["scannedAtUtc"] = JsonValue::MakeString(r.scannedAtUtc);
    root.objVal["fileName"] = JsonValue::MakeString(WideToUtf8(r.metadata.fileName));
    root.objVal["filePath"] = JsonValue::MakeString(WideToUtf8(r.metadata.filePath));
    root.objVal["fileSize"] = JsonValue::MakeInt(static_cast<int64_t>(r.metadata.fileSize));
    root.objVal["sha256"] = JsonValue::MakeString(r.sha256);
    root.objVal["md5"] = JsonValue::MakeString(r.md5);
    root.objVal["riskScore"] = JsonValue::MakeInt(r.riskScore);
    root.objVal["riskLevel"] = JsonValue::MakeString(RiskLevelToString(r.riskLevel));
    root.objVal["summaryVerdict"] = JsonValue::MakeString(r.summaryVerdict);
    root.objVal["overallEntropy"] = JsonValue::MakeNumber(r.entropy.overallEntropy);
    root.objVal["signed"] = JsonValue::MakeBool(r.signature.isSigned);
    root.objVal["trustedSignature"] = JsonValue::MakeBool(r.signature.isTrusted);
    root.objVal["signatureStatus"] = JsonValue::MakeString(r.signature.statusText);
    root.objVal["signerSubject"] = JsonValue::MakeString(r.signature.signer.subject);

    JsonValue inds = JsonValue::MakeArray();
    for (const auto& ind : r.indicators) {
        JsonValue item = JsonValue::MakeObject();
        item.objVal["id"] = JsonValue::MakeString(ind.id);
        item.objVal["title"] = JsonValue::MakeString(ind.title);
        item.objVal["category"] = JsonValue::MakeString(CategoryToString(ind.category));
        item.objVal["severity"] = JsonValue::MakeString(SeverityToString(ind.severity));
        item.objVal["description"] = JsonValue::MakeString(ind.description);
        item.objVal["evidence"] = JsonValue::MakeString(ind.evidence);
        inds.arrVal.push_back(std::move(item));
    }
    root.objVal["indicators"] = std::move(inds);

    JsonValue secs = JsonValue::MakeArray();
    for (const auto& s : r.pe.sections) {
        JsonValue item = JsonValue::MakeObject();
        item.objVal["name"] = JsonValue::MakeString(s.name);
        item.objVal["entropy"] = JsonValue::MakeNumber(s.entropy);
        item.objVal["rawSize"] = JsonValue::MakeInt(s.rawDataSize);
        item.objVal["virtualSize"] = JsonValue::MakeInt(s.virtualSize);
        item.objVal["suspicious"] = JsonValue::MakeBool(s.isSuspicious);
        secs.arrVal.push_back(std::move(item));
    }
    root.objVal["sections"] = std::move(secs);
    return root.Dump(2);
}

std::string DetectionEngine::ExportScanResultHtml(const ScanResult& r) {
    auto esc = [](const std::string& s) {
        std::string out;
        for (char c : s) {
            if (c == '<') out += "&lt;";
            else if (c == '>') out += "&gt;";
            else if (c == '&') out += "&amp;";
            else if (c == '"') out += "&quot;";
            else out.push_back(c);
        }
        return out;
    };
    std::ostringstream html;
    html << "<!DOCTYPE html><html><head><meta charset='utf-8'><title>NYX404 Report - "
         << esc(WideToUtf8(r.metadata.fileName)) << "</title>"
         << "<style>body{background:#09090c;color:#f8fafc;font-family:'Segoe UI',sans-serif;padding:32px;}"
         << "h1{color:#e11d48;} .card{background:#121218;border:1px solid #262632;border-radius:10px;padding:18px;margin:16px 0;}"
         << "table{width:100%;border-collapse:collapse;} th,td{padding:8px;border-bottom:1px solid #262632;text-align:left;font-size:13px;}"
         << "th{color:#94a3b8;} code{color:#fca5a5;}</style></head><body>"
         << "<h1>NYX404 Security Scanner Report</h1>"
         << "<div class='card'><b>File:</b> " << esc(WideToUtf8(r.metadata.filePath)) << "<br>"
         << "<b>SHA256:</b> <code>" << esc(r.sha256) << "</code><br>"
         << "<b>Risk Level:</b> " << RiskLevelToString(r.riskLevel) << " (" << r.riskScore << "/100)<br>"
         << "<b>Verdict:</b> " << esc(r.summaryVerdict) << "</div>"
         << "<div class='card'><h3>Indicators (" << r.indicators.size() << ")</h3><table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Evidence</th></tr>";
    for (const auto& ind : r.indicators) {
        html << "<tr><td>" << SeverityToString(ind.severity) << "</td><td>" << CategoryToString(ind.category)
             << "</td><td><b>" << esc(ind.title) << "</b><br>" << esc(ind.description) << "</td><td><code>"
             << esc(ind.evidence) << "</code></td></tr>";
    }
    html << "</table></div></body></html>";
    return html.str();
}

} // namespace nyx
