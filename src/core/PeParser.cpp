#include "core/PeParser.h"
#include "core/CryptoHash.h"
#include "core/Utils.h"

#include <windows.h>
#include <winver.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <unordered_set>

namespace nyx {

namespace {

template <typename T>
bool SafeRead(const uint8_t* base, size_t size, uint64_t offset, T& out) {
    if (!base) return false;
    if (offset > size) return false;
    if (sizeof(T) > size - offset) return false;
    std::memcpy(&out, base + offset, sizeof(T));
    return true;
}

bool SafeReadBytes(const uint8_t* base, size_t size, uint64_t offset, size_t len, void* dst) {
    if (!base || !dst) return false;
    if (offset > size || len > size - offset) return false;
    std::memcpy(dst, base + offset, len);
    return true;
}

std::string SafeReadAsciiZ(const uint8_t* base, size_t size, uint64_t offset, size_t maxLen = 260) {
    if (!base || offset >= size) return {};
    size_t avail = static_cast<size_t>(std::min<uint64_t>(maxLen, size - offset));
    std::string out;
    out.reserve(std::min<size_t>(avail, 64));
    for (size_t i = 0; i < avail; ++i) {
        char c = static_cast<char>(base[offset + i]);
        if (c == '\0') break;
        if (static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) < 0x7F) {
            out.push_back(c);
        } else {
            out.push_back('?');
        }
    }
    return out;
}

std::string MachineToName(uint16_t machine) {
    switch (machine) {
        case IMAGE_FILE_MACHINE_I386:  return "x86 (32-bit)";
        case IMAGE_FILE_MACHINE_AMD64: return "x64 (AMD64)";
        case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
        case IMAGE_FILE_MACHINE_ARMNT: return "ARM Thumb-2";
        case IMAGE_FILE_MACHINE_IA64:  return "Intel Itanium";
        default: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "Unknown (0x%04X)", machine);
            return buf;
        }
    }
}

std::string SubsystemToName(uint16_t sub) {
    switch (sub) {
        case IMAGE_SUBSYSTEM_NATIVE:                  return "Native (Driver/Kernel)";
        case IMAGE_SUBSYSTEM_WINDOWS_GUI:             return "Windows GUI";
        case IMAGE_SUBSYSTEM_WINDOWS_CUI:             return "Windows Console (CUI)";
        case IMAGE_SUBSYSTEM_EFI_APPLICATION:         return "EFI Application";
        case IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: return "EFI Boot Driver";
        case IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:      return "EFI Runtime Driver";
        default: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "Other (%u)", sub);
            return buf;
        }
    }
}

bool RvaToFileOffset(uint32_t rva, const std::vector<PeSectionInfo>& sections, uint32_t sizeOfHeaders, uint64_t& outOffset) {
    if (rva == 0) return false;
    if (rva < sizeOfHeaders) {
        outOffset = rva;
        return true;
    }
    for (const auto& sec : sections) {
        uint64_t vaStart = sec.virtualAddress;
        uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawDataSize);
        if (span == 0) continue;
        if (rva >= vaStart && rva < vaStart + span) {
            uint64_t delta = rva - vaStart;
            if (delta >= sec.rawDataSize) return false; // unmapped / BSS area
            outOffset = static_cast<uint64_t>(sec.rawDataOffset) + delta;
            return true;
        }
    }
    return false;
}

std::string FindSectionForRva(uint32_t rva, const std::vector<PeSectionInfo>& sections) {
    for (const auto& sec : sections) {
        uint64_t vaStart = sec.virtualAddress;
        uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawDataSize);
        if (span > 0 && rva >= vaStart && rva < vaStart + span) {
            return sec.name;
        }
    }
    return {};
}

bool IsStandardSectionName(const std::string& name) {
    static const std::unordered_set<std::string> kStd = {
        ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc",
        ".idata", ".edata", ".tls", ".bss", ".xdata", ".crt",
        ".gfids", ".giats", ".gljmp", ".00cfg", "init", "page",
        ".didat", ".debug", ".orpc", ".sxdata", "_rdata"
    };
    std::string low = ToLowerAscii(name);
    if (kStd.count(low)) return true;
    if (low.rfind("page", 0) == 0) return true;
    return false;
}

bool IsKnownPackerSection(const std::string& name) {
    std::string low = ToLowerAscii(name);
    static const char* kPackers[] = {
        "upx", "aspack", "adata", "fsg", "mpress", "nsp0", "nsp1",
        "petite", "pec", "vmp", "themida", "enigma", "obsidium",
        "mew", "yoda", ".perplex", "kkrunchy", "rlpack"
    };
    for (const char* p : kPackers) {
        if (low.find(p) != std::string::npos) return true;
    }
    return false;
}

bool IsFlaggedSuspiciousApi(const std::string& api) {
    static const std::unordered_set<std::string> kFlagged = {
        // Injection / Memory manipulation
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
        "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtCreateThreadEx", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext",
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "RtlCreateUserThread",
        "OpenProcess", "NtOpenProcess", "ResumeThread", "SuspendThread",
        // Keylogging / Spying / Hooking
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
        "GetKeyboardState", "GetForegroundWindow", "GetWindowTextA", "GetWindowTextW",
        "BitBlt", "GetDC", "GetWindowDC", "CreateCompatibleBitmap", "OpenClipboard", "GetClipboardData",
        "AttachThreadInput", "CallNextHookEx",
        // Execution / Process creation
        "CreateProcessA", "CreateProcessW", "CreateProcessInternalW", "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExA", "ShellExecuteExW", "WinExec", "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
        // Persistence / Services / Registry
        "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
        "CreateServiceA", "CreateServiceW", "OpenSCManagerA", "OpenSCManagerW",
        "StartServiceA", "StartServiceW", "ChangeServiceConfigW",
        // Network / Download / C2
        "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
        "InternetConnectA", "InternetConnectW", "HttpOpenRequestA", "HttpOpenRequestW",
        "HttpSendRequestA", "HttpSendRequestW", "URLDownloadToFileA", "URLDownloadToFileW",
        "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
        "WSAStartup", "socket", "connect", "send", "recv", "WSASocketA", "WSASocketW",
        "DnsQuery_A", "DnsQuery_W",
        // Crypto / Ransomware / File Enumeration
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW",
        "CryptGenRandom", "BCryptEncrypt", "BCryptGenerateSymmetricKey",
        "FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW",
        "DeleteFileA", "DeleteFileW", "MoveFileExA", "MoveFileExW",
        "WNetOpenEnumW", "WNetEnumResourceW",
        // Evasion / Anti-Debug / Privilege
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "OutputDebugStringA", "OutputDebugStringW", "GetTickCount", "QueryPerformanceCounter",
        "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueW",
        "MiniDumpWriteDump", "LsaRetrievePrivateData"
    };
    return kFlagged.count(api) > 0;
}

uint32_t ComputePeCheckSum(const uint8_t* data, size_t size, uint64_t checkSumFieldOffset) {
    if (!data || size < 64) return 0;
    uint64_t sum = 0;
    for (size_t i = 0; i + 1 < size; i += 2) {
        if (i == checkSumFieldOffset || i == checkSumFieldOffset + 2) continue;
        uint16_t word = static_cast<uint16_t>(data[i]) | (static_cast<uint16_t>(data[i + 1]) << 8);
        sum += word;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    if (size & 1) {
        sum += data[size - 1];
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint32_t>(sum + size);
}

void ExtractVersionInfo(const std::wstring& filePath, FileMetadata& meta) {
    DWORD handle = 0;
    DWORD verSize = GetFileVersionInfoSizeW(filePath.c_str(), &handle);
    if (verSize == 0 || verSize > 4 * 1024 * 1024) return;

    std::vector<uint8_t> verData(verSize);
    if (!GetFileVersionInfoW(filePath.c_str(), 0, verSize, verData.data())) return;

    struct LangAndCodePage { WORD lang; WORD cp; };
    LangAndCodePage* translate = nullptr;
    UINT cbTranslate = 0;

    std::vector<std::pair<WORD, WORD>> candidates;
    if (VerQueryValueW(verData.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&translate), &cbTranslate) &&
        translate && cbTranslate >= sizeof(LangAndCodePage)) {
        UINT count = cbTranslate / sizeof(LangAndCodePage);
        for (UINT i = 0; i < count && i < 8; ++i) {
            candidates.emplace_back(translate[i].lang, translate[i].cp);
        }
    }
    candidates.emplace_back(WORD{0x0409}, WORD{0x04B0}); // US English Unicode fallback
    candidates.emplace_back(WORD{0x0409}, WORD{0x04E4}); // US English Windows Multilingual

    auto queryStr = [&](const wchar_t* key) -> std::string {
        for (auto [lang, cp] : candidates) {
            wchar_t subBlock[128];
            std::swprintf(subBlock, 128, L"\\StringFileInfo\\%04x%04x\\%s", lang, cp, key);
            LPWSTR val = nullptr;
            UINT len = 0;
            if (VerQueryValueW(verData.data(), subBlock, reinterpret_cast<LPVOID*>(&val), &len) && val && len > 0) {
                std::wstring w(val);
                std::string u = TrimAscii(WideToUtf8(w));
                if (!u.empty()) return u;
            }
        }
        return {};
    };

    meta.companyName = queryStr(L"CompanyName");
    meta.productName = queryStr(L"ProductName");
    meta.fileDescription = queryStr(L"FileDescription");
    meta.fileVersion = queryStr(L"FileVersion");
    meta.originalFilename = queryStr(L"OriginalFilename");
    meta.legalCopyright = queryStr(L"LegalCopyright");
}

} // namespace

PeInfo PeParser::ParseFromBuffer(const uint8_t* data, size_t bufferSize, uint64_t totalFileSize) {
    PeInfo pe;
    if (!data || bufferSize < sizeof(IMAGE_DOS_HEADER)) {
        pe.isMalformed = true;
        pe.structuralNotes.push_back("File is smaller than a valid MS-DOS header.");
        return pe;
    }

    IMAGE_DOS_HEADER dos{};
    if (!SafeRead(data, bufferSize, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        pe.structuralNotes.push_back("Missing MZ/DOS signature (not a standard PE executable).");
        return pe;
    }

    if (dos.e_lfanew < 0 || static_cast<uint64_t>(dos.e_lfanew) + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) > bufferSize) {
        pe.isMalformed = true;
        pe.structuralNotes.push_back("Invalid or out-of-bounds e_lfanew PE header offset.");
        return pe;
    }

    const uint64_t ntOffset = static_cast<uint64_t>(dos.e_lfanew);
    uint32_t ntSig = 0;
    if (!SafeRead(data, bufferSize, ntOffset, ntSig) || ntSig != IMAGE_NT_SIGNATURE) {
        pe.isMalformed = true;
        pe.structuralNotes.push_back("Missing PE\\0\\0 signature at e_lfanew.");
        return pe;
    }

    IMAGE_FILE_HEADER fh{};
    if (!SafeRead(data, bufferSize, ntOffset + sizeof(uint32_t), fh)) {
        pe.isMalformed = true;
        pe.structuralNotes.push_back("Truncated COFF File Header.");
        return pe;
    }

    pe.isValidPe = true;
    pe.machine = fh.Machine;
    pe.machineName = MachineToName(fh.Machine);
    pe.timeDateStamp = fh.TimeDateStamp;
    pe.compiledUtc = UnixTimeToUtcString(fh.TimeDateStamp);
    pe.characteristics = fh.Characteristics;
    pe.isDll = (fh.Characteristics & IMAGE_FILE_DLL) != 0;

    if (fh.NumberOfSections == 0 || fh.NumberOfSections > 96) {
        pe.isMalformed = true;
        pe.structuralNotes.push_back("Unusual section count: " + std::to_string(fh.NumberOfSections));
    }

    const uint64_t optOffset = ntOffset + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER);
    uint16_t optMagic = 0;
    if (!SafeRead(data, bufferSize, optOffset, optMagic)) {
        pe.isMalformed = true;
        pe.structuralNotes.push_back("Truncated Optional Header.");
        return pe;
    }

    std::array<IMAGE_DATA_DIRECTORY, IMAGE_NUMBEROF_DIRECTORY_ENTRIES> dataDirs{};
    uint32_t numRvas = 0;
    uint64_t checkSumOffset = 0;

    if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 opt32{};
        if (!SafeRead(data, bufferSize, optOffset, opt32)) {
            pe.isMalformed = true;
            pe.structuralNotes.push_back("Truncated PE32 Optional Header.");
            return pe;
        }
        pe.is64Bit = false;
        pe.subsystem = opt32.Subsystem;
        pe.subsystemName = SubsystemToName(opt32.Subsystem);
        pe.dllCharacteristics = opt32.DllCharacteristics;
        pe.addressOfEntryPoint = opt32.AddressOfEntryPoint;
        pe.imageBase = opt32.ImageBase;
        pe.sizeOfImage = opt32.SizeOfImage;
        pe.sizeOfHeaders = opt32.SizeOfHeaders;
        pe.headerCheckSum = opt32.CheckSum;
        checkSumOffset = optOffset + offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum);
        numRvas = std::min<uint32_t>(opt32.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < numRvas; ++i) dataDirs[i] = opt32.DataDirectory[i];
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt64{};
        if (!SafeRead(data, bufferSize, optOffset, opt64)) {
            pe.isMalformed = true;
            pe.structuralNotes.push_back("Truncated PE32+ Optional Header.");
            return pe;
        }
        pe.is64Bit = true;
        pe.subsystem = opt64.Subsystem;
        pe.subsystemName = SubsystemToName(opt64.Subsystem);
        pe.dllCharacteristics = opt64.DllCharacteristics;
        pe.addressOfEntryPoint = opt64.AddressOfEntryPoint;
        pe.imageBase = opt64.ImageBase;
        pe.sizeOfImage = opt64.SizeOfImage;
        pe.sizeOfHeaders = opt64.SizeOfHeaders;
        pe.headerCheckSum = opt64.CheckSum;
        checkSumOffset = optOffset + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
        numRvas = std::min<uint32_t>(opt64.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < numRvas; ++i) dataDirs[i] = opt64.DataDirectory[i];
    } else {
        pe.isMalformed = true;
        pe.structuralNotes.push_back("Unknown Optional Header magic.");
        return pe;
    }

    pe.isDriver = (pe.subsystem == IMAGE_SUBSYSTEM_NATIVE);
    pe.hasAslr = (pe.dllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
    pe.hasDep = (pe.dllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
    pe.hasCfg = (pe.dllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
    pe.hasNoSeh = (pe.dllCharacteristics & IMAGE_DLLCHARACTERISTICS_NO_SEH) != 0;
    pe.hasForceIntegrity = (pe.dllCharacteristics & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY) != 0;
    if (numRvas > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR && dataDirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0) {
        pe.isDotNet = true;
    }

    if (bufferSize == totalFileSize && totalFileSize <= 256ULL * 1024ULL * 1024ULL) {
        pe.computedCheckSum = ComputePeCheckSum(data, bufferSize, checkSumOffset);
        pe.checkSumValid = (pe.headerCheckSum == 0 || pe.headerCheckSum == pe.computedCheckSum);
    }

    // Parse Section Headers safely
    const uint64_t secTableOffset = optOffset + fh.SizeOfOptionalHeader;
    const uint16_t maxSections = std::min<uint16_t>(fh.NumberOfSections, 96);
    uint64_t maxSectionEnd = pe.sizeOfHeaders;

    for (uint16_t i = 0; i < maxSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!SafeRead(data, bufferSize, secTableOffset + static_cast<uint64_t>(i) * sizeof(IMAGE_SECTION_HEADER), sh)) {
            pe.isTruncated = true;
            pe.structuralNotes.push_back("Section table truncated before expected section count.");
            break;
        }
        PeSectionInfo sec;
        char rawName[9]{};
        std::memcpy(rawName, sh.Name, 8);
        sec.name = TrimAscii(std::string(rawName));
        if (sec.name.empty()) sec.name = "<unnamed>";

        sec.virtualAddress = sh.VirtualAddress;
        sec.virtualSize = sh.Misc.VirtualSize;
        sec.rawDataOffset = sh.PointerToRawData;
        sec.rawDataSize = sh.SizeOfRawData;
        sec.characteristics = sh.Characteristics;
        sec.isExecutable = (sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        sec.isWritable = (sh.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        sec.isReadable = (sh.Characteristics & IMAGE_SCN_MEM_READ) != 0;

        if (sec.rawDataSize > 0) {
            uint64_t secEnd = static_cast<uint64_t>(sec.rawDataOffset) + sec.rawDataSize;
            if (secEnd > totalFileSize) {
                pe.isTruncated = true;
                sec.isSuspicious = true;
                sec.suspicionReason = "Section raw extent exceeds total file size (truncated/malformed).";
            } else {
                maxSectionEnd = std::max(maxSectionEnd, secEnd);
            }

            if (secEnd <= bufferSize) {
                sec.entropy = ComputeShannonEntropy(data + sec.rawDataOffset, sec.rawDataSize);
            }
        }

        // Section anomaly checks
        if (sec.isExecutable && sec.isWritable) {
            sec.isSuspicious = true;
            sec.suspicionReason += (sec.suspicionReason.empty() ? "" : " ") +
                std::string("Writable+Executable (W^X violation) section.");
        }
        if (sec.entropy >= 7.2 && sec.rawDataSize >= 512) {
            sec.isSuspicious = true;
            sec.suspicionReason += (sec.suspicionReason.empty() ? "" : " ") +
                std::string("Very high entropy (likely packed/encrypted).");
        }
        if (IsKnownPackerSection(sec.name)) {
            sec.isSuspicious = true;
            sec.suspicionReason += (sec.suspicionReason.empty() ? "" : " ") +
                std::string("Known packer/protector section name.");
        } else if (!IsStandardSectionName(sec.name) && sec.isExecutable) {
            sec.isSuspicious = true;
            sec.suspicionReason += (sec.suspicionReason.empty() ? "" : " ") +
                std::string("Non-standard executable section name.");
        }
        if (sec.rawDataSize == 0 && sec.virtualSize > 0x10000 && sec.isExecutable) {
            sec.isSuspicious = true;
            sec.suspicionReason += (sec.suspicionReason.empty() ? "" : " ") +
                std::string("Zero raw size with large executable virtual size (unpacking stub indicator).");
        }

        pe.sections.push_back(std::move(sec));
    }

    if (totalFileSize > maxSectionEnd && maxSectionEnd > 0) {
        pe.overlayOffset = maxSectionEnd;
        pe.overlaySize = totalFileSize - maxSectionEnd;
    }

    pe.entryPointSection = FindSectionForRva(pe.addressOfEntryPoint, pe.sections);
    if (pe.addressOfEntryPoint != 0 && pe.entryPointSection.empty() && !pe.isDll) {
        pe.structuralNotes.push_back("Entry point RVA does not resolve to any mapped section.");
    } else if (!pe.entryPointSection.empty()) {
        std::string epLow = ToLowerAscii(pe.entryPointSection);
        if (epLow != ".text" && epLow != "code" && !pe.isDotNet && epLow != "init" && epLow != "page") {
            pe.structuralNotes.push_back("Entry point resides in unusual section '" + pe.entryPointSection + "'.");
        }
    }

    // Parse Imports (bounded)
    auto parseImportTable = [&](uint32_t dirRva, bool isDelay) {
        uint64_t offset = 0;
        if (!RvaToFileOffset(dirRva, pe.sections, pe.sizeOfHeaders, offset)) return;

        for (size_t idx = 0; idx < 256; ++idx) {
            std::string dllName;
            uint32_t origThunkRva = 0;
            uint32_t firstThunkRva = 0;

            if (!isDelay) {
                IMAGE_IMPORT_DESCRIPTOR desc{};
                if (!SafeRead(data, bufferSize, offset + idx * sizeof(desc), desc)) break;
                if (desc.Name == 0 && desc.FirstThunk == 0) break;
                uint64_t nameOff = 0;
                if (RvaToFileOffset(desc.Name, pe.sections, pe.sizeOfHeaders, nameOff)) {
                    dllName = SafeReadAsciiZ(data, bufferSize, nameOff, 128);
                }
                origThunkRva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
                firstThunkRva = desc.FirstThunk;
            } else {
                IMAGE_DELAYLOAD_DESCRIPTOR ddesc{};
                if (!SafeRead(data, bufferSize, offset + idx * sizeof(ddesc), ddesc)) break;
                if (ddesc.DllNameRVA == 0) break;
                uint64_t nameOff = 0;
                if (RvaToFileOffset(ddesc.DllNameRVA, pe.sections, pe.sizeOfHeaders, nameOff)) {
                    dllName = SafeReadAsciiZ(data, bufferSize, nameOff, 128);
                }
                origThunkRva = ddesc.ImportNameTableRVA;
                firstThunkRva = ddesc.ImportAddressTableRVA;
            }

            if (dllName.empty()) continue;
            PeImportDll imp;
            imp.dllName = dllName;
            imp.isDelayLoaded = isDelay;

            uint64_t thunkOff = 0;
            if (RvaToFileOffset(origThunkRva ? origThunkRva : firstThunkRva, pe.sections, pe.sizeOfHeaders, thunkOff)) {
                for (size_t t = 0; t < 1024; ++t) {
                    if (pe.is64Bit) {
                        uint64_t val = 0;
                        if (!SafeRead(data, bufferSize, thunkOff + t * 8ULL, val) || val == 0) break;
                        if (val & IMAGE_ORDINAL_FLAG64) {
                            imp.functions.push_back("Ordinal#" + std::to_string(val & 0xFFFF));
                        } else {
                            uint64_t hintNameOff = 0;
                            if (RvaToFileOffset(static_cast<uint32_t>(val & 0xFFFFFFFFULL), pe.sections, pe.sizeOfHeaders, hintNameOff)) {
                                std::string fn = SafeReadAsciiZ(data, bufferSize, hintNameOff + 2, 160);
                                if (!fn.empty()) {
                                    if (IsFlaggedSuspiciousApi(fn)) imp.flaggedApis.push_back(fn);
                                    imp.functions.push_back(std::move(fn));
                                }
                            }
                        }
                    } else {
                        uint32_t val = 0;
                        if (!SafeRead(data, bufferSize, thunkOff + t * 4ULL, val) || val == 0) break;
                        if (val & IMAGE_ORDINAL_FLAG32) {
                            imp.functions.push_back("Ordinal#" + std::to_string(val & 0xFFFF));
                        } else {
                            uint64_t hintNameOff = 0;
                            if (RvaToFileOffset(val, pe.sections, pe.sizeOfHeaders, hintNameOff)) {
                                std::string fn = SafeReadAsciiZ(data, bufferSize, hintNameOff + 2, 160);
                                if (!fn.empty()) {
                                    if (IsFlaggedSuspiciousApi(fn)) imp.flaggedApis.push_back(fn);
                                    imp.functions.push_back(std::move(fn));
                                }
                            }
                        }
                    }
                }
            }
            pe.imports.push_back(std::move(imp));
        }
    };

    if (numRvas > IMAGE_DIRECTORY_ENTRY_IMPORT && dataDirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        parseImportTable(dataDirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress, false);
    }
    if (numRvas > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT && dataDirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress != 0) {
        parseImportTable(dataDirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress, true);
    }

    // Parse Exports (summary)
    if (numRvas > IMAGE_DIRECTORY_ENTRY_EXPORT && dataDirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress != 0) {
        uint64_t expOff = 0;
        if (RvaToFileOffset(dataDirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress, pe.sections, pe.sizeOfHeaders, expOff)) {
            IMAGE_EXPORT_DIRECTORY expDir{};
            if (SafeRead(data, bufferSize, expOff, expDir)) {
                pe.exportCount = expDir.NumberOfNames;
                uint64_t namesOff = 0;
                if (expDir.NumberOfNames > 0 && RvaToFileOffset(expDir.AddressOfNames, pe.sections, pe.sizeOfHeaders, namesOff)) {
                    uint32_t limit = std::min<uint32_t>(expDir.NumberOfNames, 64);
                    for (uint32_t i = 0; i < limit; ++i) {
                        uint32_t nameRva = 0;
                        if (!SafeRead(data, bufferSize, namesOff + i * 4ULL, nameRva)) break;
                        uint64_t strOff = 0;
                        if (RvaToFileOffset(nameRva, pe.sections, pe.sizeOfHeaders, strOff)) {
                            std::string fn = SafeReadAsciiZ(data, bufferSize, strOff, 128);
                            if (!fn.empty()) pe.exportedFunctions.push_back(std::move(fn));
                        }
                    }
                }
            }
        }
    }

    // Parse TLS Callbacks
    if (numRvas > IMAGE_DIRECTORY_ENTRY_TLS && dataDirs[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0) {
        uint64_t tlsOff = 0;
        if (RvaToFileOffset(dataDirs[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress, pe.sections, pe.sizeOfHeaders, tlsOff)) {
            uint64_t cbVa = 0;
            if (pe.is64Bit) {
                IMAGE_TLS_DIRECTORY64 tls64{};
                if (SafeRead(data, bufferSize, tlsOff, tls64)) cbVa = tls64.AddressOfCallBacks;
            } else {
                IMAGE_TLS_DIRECTORY32 tls32{};
                if (SafeRead(data, bufferSize, tlsOff, tls32)) cbVa = tls32.AddressOfCallBacks;
            }
            if (cbVa >= pe.imageBase && (cbVa - pe.imageBase) <= 0xFFFFFFFFULL) {
                uint32_t cbRva = static_cast<uint32_t>(cbVa - pe.imageBase);
                uint64_t cbOff = 0;
                if (RvaToFileOffset(cbRva, pe.sections, pe.sizeOfHeaders, cbOff)) {
                    for (uint32_t i = 0; i < 32; ++i) {
                        if (pe.is64Bit) {
                            uint64_t ptr = 0;
                            if (!SafeRead(data, bufferSize, cbOff + i * 8ULL, ptr) || ptr == 0) break;
                            pe.tlsCallbackCount++;
                        } else {
                            uint32_t ptr = 0;
                            if (!SafeRead(data, bufferSize, cbOff + i * 4ULL, ptr) || ptr == 0) break;
                            pe.tlsCallbackCount++;
                        }
                    }
                }
            }
        }
    }

    // Parse Debug PDB Path
    if (numRvas > IMAGE_DIRECTORY_ENTRY_DEBUG && dataDirs[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress != 0) {
        uint64_t dbgOff = 0;
        if (RvaToFileOffset(dataDirs[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress, pe.sections, pe.sizeOfHeaders, dbgOff)) {
            uint32_t entries = std::min<uint32_t>(dataDirs[IMAGE_DIRECTORY_ENTRY_DEBUG].Size / sizeof(IMAGE_DEBUG_DIRECTORY), 8);
            for (uint32_t i = 0; i < entries; ++i) {
                IMAGE_DEBUG_DIRECTORY dd{};
                if (!SafeRead(data, bufferSize, dbgOff + i * sizeof(dd), dd)) break;
                if (dd.Type == IMAGE_DEBUG_TYPE_CODEVIEW && dd.PointerToRawData > 0 && dd.SizeOfData >= 24 && dd.SizeOfData < 1024) {
                    uint32_t cvSig = 0;
                    if (SafeRead(data, bufferSize, dd.PointerToRawData, cvSig) && cvSig == 0x53445352) { // 'RSDS'
                        pe.pdbPath = SafeReadAsciiZ(data, bufferSize, static_cast<uint64_t>(dd.PointerToRawData) + 24, 260);
                        break;
                    }
                }
            }
        }
    }

    return pe;
}

bool PeParser::AnalyzeFile(
    const std::wstring& filePath,
    FileMetadata& outMeta,
    PeInfo& outPe,
    EntropyReport& outEntropy) {

    outMeta = FileMetadata{};
    outMeta.filePath = filePath;
    size_t slash = filePath.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        outMeta.directory = filePath.substr(0, slash);
        outMeta.fileName = filePath.substr(slash + 1);
    } else {
        outMeta.fileName = filePath;
    }
    size_t dot = outMeta.fileName.find_last_of(L'.');
    if (dot != std::wstring::npos) {
        outMeta.extension = Utf8ToWide(ToLowerAscii(WideToUtf8(outMeta.fileName.substr(dot))));
    }

    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(filePath.c_str(), GetFileExInfoStandard, &fad)) {
        return false;
    }
    outMeta.isReadOnly = (fad.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    outMeta.isHidden = (fad.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
    outMeta.isSystem = (fad.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM) != 0;
    outMeta.createdUtc = FileTimeToUtcString((static_cast<uint64_t>(fad.ftCreationTime.dwHighDateTime) << 32) | fad.ftCreationTime.dwLowDateTime);
    outMeta.modifiedUtc = FileTimeToUtcString((static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) | fad.ftLastWriteTime.dwLowDateTime);
    outMeta.accessedUtc = FileTimeToUtcString((static_cast<uint64_t>(fad.ftLastAccessTime.dwHighDateTime) << 32) | fad.ftLastAccessTime.dwLowDateTime);

    HANDLE hFile = CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER liSize{};
    if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < 0) {
        CloseHandle(hFile);
        return false;
    }
    outMeta.fileSize = static_cast<uint64_t>(liSize.QuadPart);

    ExtractVersionInfo(filePath, outMeta);

    if (outMeta.fileSize == 0) {
        CloseHandle(hFile);
        outPe.structuralNotes.push_back("File is empty (0 bytes).");
        return true;
    }

    // Use read-only memory mapping up to 256 MB; for larger files, parse first 32 MB for PE headers + streaming entropy
    constexpr uint64_t kMaxMapSize = 256ULL * 1024ULL * 1024ULL;
    const uint64_t mapBytes = std::min(outMeta.fileSize, kMaxMapSize);

    HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (hMap) {
        const uint8_t* view = static_cast<const uint8_t*>(
            MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(mapBytes)));
        if (view) {
            outPe = ParseFromBuffer(view, static_cast<size_t>(mapBytes), outMeta.fileSize);

            // Compute block entropy profile (up to 64 bins) on mapped view
            constexpr size_t kBins = 64;
            outEntropy.blockProfile.clear();
            if (mapBytes >= kBins) {
                size_t binSize = static_cast<size_t>(mapBytes / kBins);
                for (size_t b = 0; b < kBins; ++b) {
                    size_t off = b * binSize;
                    size_t len = (b + 1 == kBins) ? (static_cast<size_t>(mapBytes) - off) : binSize;
                    outEntropy.blockProfile.push_back(ComputeShannonEntropy(view + off, len));
                }
            } else {
                outEntropy.blockProfile.push_back(ComputeShannonEntropy(view, static_cast<size_t>(mapBytes)));
            }

            UnmapViewOfFile(view);
        }
        CloseHandle(hMap);
    }

    // Streaming overall Shannon entropy across entire file (handles >256MB files cleanly)
    SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
    uint64_t counts[256]{};
    uint64_t totalRead = 0;
    std::vector<uint8_t> buf(1024 * 1024);
    while (true) {
        DWORD rb = 0;
        if (!ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &rb, nullptr) || rb == 0) break;
        for (DWORD i = 0; i < rb; ++i) counts[buf[i]]++;
        totalRead += rb;
    }
    CloseHandle(hFile);

    outEntropy.overallEntropy = ComputeShannonEntropyFromCounts(counts, totalRead);
    double maxSec = 0.0;
    for (const auto& s : outPe.sections) {
        maxSec = std::max(maxSec, s.entropy);
    }
    outEntropy.maxSectionEntropy = maxSec;
    outEntropy.hasHighEntropy = (outEntropy.overallEntropy >= 7.1 || maxSec >= 7.3);
    outEntropy.likelyPacked = (maxSec >= 7.4) || (outEntropy.overallEntropy >= 7.35 && outPe.imports.size() <= 3);

    return true;
}

} // namespace nyx
