#include "core/Storage.h"
#include "core/Types.h"
#include "core/Utils.h"

#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <string>
#include <vector>

namespace {

std::wstring GetExeDirectory() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf);
    size_t pos = p.find_last_of(L"\\/");
    return (pos != std::wstring::npos) ? p.substr(0, pos) : L".";
}

std::wstring GetInstallDir() {
    PWSTR localAppData = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData) {
        base = localAppData;
        CoTaskMemFree(localAppData);
    }
    return base + L"\\Programs\\NYX404";
}

bool CreateShortcut(const std::wstring& lnkPath, const std::wstring& targetExe, const std::wstring& workDir, const std::wstring& desc) {
    IShellLinkW* psl = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&psl)))) {
        return false;
    }
    psl->SetPath(targetExe.c_str());
    psl->SetWorkingDirectory(workDir.c_str());
    psl->SetDescription(desc.c_str());
    psl->SetIconLocation(targetExe.c_str(), 0);

    IPersistFile* ppf = nullptr;
    bool ok = false;
    if (SUCCEEDED(psl->QueryInterface(IID_PPV_ARGS(&ppf)))) {
        ok = SUCCEEDED(ppf->Save(lnkPath.c_str(), TRUE));
        ppf->Release();
    }
    psl->Release();
    return ok;
}

void CreateDirectoryRecursive(const std::wstring& dir) {
    SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
}

void RegisterUninstallEntry(const std::wstring& installDir, const std::wstring& exePath, const std::wstring& setupCopyPath) {
    HKEY hKey = nullptr;
    const wchar_t* subKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NYX404Scanner";
    if (RegCreateKeyExW(HKEY_CURRENT_USER, subKey, 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
        auto setStr = [&](const wchar_t* name, const std::wstring& val) {
            RegSetValueExW(hKey, name, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(val.c_str()),
                           static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
        };
        setStr(L"DisplayName", L"NYX404 Security Scanner");
        setStr(L"DisplayVersion", L"1.0.0");
        setStr(L"Publisher", L"NYX404 Security Lab");
        setStr(L"InstallLocation", installDir);
        setStr(L"DisplayIcon", exePath);
        setStr(L"UninstallString", L"\"" + setupCopyPath + L"\" /uninstall");
        DWORD noMod = 1;
        RegSetValueExW(hKey, L"NoModify", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&noMod), sizeof(noMod));
        RegSetValueExW(hKey, L"NoRepair", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&noMod), sizeof(noMod));
        RegCloseKey(hKey);
    }
}

void SeedKeysIfPresent() {
    nyx::AppSettings s = nyx::Storage::LoadSettings();
    s.autoCheckVirusTotalHash = true;
    s.autoCheckAbuseChHash = true;

    std::wstring seedPath = GetExeDirectory() + L"\\nyx404_keys.json";
    std::string txt;
    if (nyx::ReadAllTextUtf8(seedPath, txt)) {
        if (auto root = nyx::JsonValue::Parse(txt)) {
            std::string vt = nyx::TrimAscii(root->GetString("vtApiKey"));
            std::string ac = nyx::TrimAscii(root->GetString("abuseChKey"));
            if (!vt.empty()) s.vtApiKey = vt;
            if (!ac.empty()) s.abuseChKey = ac;
        }
    }
    nyx::Storage::SaveSettings(s);
}

int DoUninstall(bool silent) {
    if (!silent) {
        if (MessageBoxW(nullptr, L"Uninstall NYX404 Security Scanner from this PC?",
                        L"NYX404 Uninstall", MB_YESNO | MB_ICONQUESTION) != IDYES) {
            return 0;
        }
    }
    std::wstring installDir = GetInstallDir();
    DeleteFileW((installDir + L"\\NYX404Scanner.exe").c_str());

    PWSTR desk = nullptr, startMenu = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desk)) && desk) {
        DeleteFileW((std::wstring(desk) + L"\\NYX404 Security Scanner.lnk").c_str());
        CoTaskMemFree(desk);
    }
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Programs, 0, nullptr, &startMenu)) && startMenu) {
        DeleteFileW((std::wstring(startMenu) + L"\\NYX404 Security Scanner.lnk").c_str());
        CoTaskMemFree(startMenu);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NYX404Scanner");
    RemoveDirectoryW(installDir.c_str());

    if (!silent) {
        MessageBoxW(nullptr, L"NYX404 Security Scanner has been uninstalled.", L"NYX404 Uninstall", MB_OK | MB_ICONINFORMATION);
    }
    return 0;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR lpCmdLine, int) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    std::wstring cmd = lpCmdLine ? lpCmdLine : L"";
    bool silent = (cmd.find(L"/S") != std::wstring::npos || cmd.find(L"/s") != std::wstring::npos);
    bool uninstall = (cmd.find(L"/uninstall") != std::wstring::npos);

    if (uninstall) {
        int r = DoUninstall(silent);
        CoUninitialize();
        return r;
    }

    std::wstring installDir = GetInstallDir();
    if (!silent) {
        std::wstring prompt = L"Install NYX404 Security Scanner (Deep Minimal v1.0.0)?\n\n"
                              L"Destination: " + installDir + L"\n"
                              L"Creates Start Menu & Desktop shortcuts and enables Cloud Threat Intel defaults.";
        if (MessageBoxW(nullptr, prompt.c_str(), L"NYX404 Security Scanner Setup", MB_YESNO | MB_ICONINFORMATION) != IDYES) {
            CoUninitialize();
            return 0;
        }
    }

    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(301), RT_RCDATA);
    if (!hRes) {
        if (!silent) MessageBoxW(nullptr, L"Embedded application payload not found.", L"Setup Error", MB_OK | MB_ICONERROR);
        CoUninitialize();
        return 1;
    }
    DWORD sz = SizeofResource(nullptr, hRes);
    HGLOBAL hMem = LoadResource(nullptr, hRes);
    void* ptr = hMem ? LockResource(hMem) : nullptr;
    if (!ptr || sz == 0) {
        if (!silent) MessageBoxW(nullptr, L"Failed to lock embedded installer payload.", L"Setup Error", MB_OK | MB_ICONERROR);
        CoUninitialize();
        return 1;
    }

    CreateDirectoryRecursive(installDir);
    std::wstring targetExe = installDir + L"\\NYX404Scanner.exe";
    std::vector<uint8_t> payload(static_cast<const uint8_t*>(ptr), static_cast<const uint8_t*>(ptr) + sz);
    if (!nyx::WriteAllBytes(targetExe, payload)) {
        if (!silent) MessageBoxW(nullptr, L"Failed to write NYX404Scanner.exe (close running instance if open).", L"Setup Error", MB_OK | MB_ICONERROR);
        CoUninitialize();
        return 1;
    }

    wchar_t selfPath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    std::wstring setupCopy = installDir + L"\\NYX404Setup.exe";
    CopyFileW(selfPath, setupCopy.c_str(), FALSE);

    PWSTR desk = nullptr, startMenu = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desk)) && desk) {
        CreateShortcut(std::wstring(desk) + L"\\NYX404 Security Scanner.lnk", targetExe, installDir, L"NYX404 Security Scanner");
        CoTaskMemFree(desk);
    }
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Programs, 0, nullptr, &startMenu)) && startMenu) {
        CreateShortcut(std::wstring(startMenu) + L"\\NYX404 Security Scanner.lnk", targetExe, installDir, L"NYX404 Security Scanner");
        CoTaskMemFree(startMenu);
    }

    RegisterUninstallEntry(installDir, targetExe, setupCopy);
    SeedKeysIfPresent();

    if (!silent) {
        if (MessageBoxW(nullptr, L"NYX404 Security Scanner installed successfully!\n\nLaunch NYX404 Security Scanner now?",
                        L"Setup Complete", MB_YESNO | MB_ICONINFORMATION) == IDYES) {
            ShellExecuteW(nullptr, L"open", targetExe.c_str(), nullptr, installDir.c_str(), SW_SHOWNORMAL);
        }
    }

    CoUninitialize();
    return 0;
}
