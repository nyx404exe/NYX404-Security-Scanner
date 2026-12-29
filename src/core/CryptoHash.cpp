#include "core/CryptoHash.h"
#include "core/Utils.h"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <vector>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace nyx {

namespace {
struct BCryptHasher {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<uint8_t> hashObj;
    std::vector<uint8_t> digest;

    bool Init(LPCWSTR algId) {
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, 0))) return false;
        DWORD objLen = 0, cbData = 0, hashLen = 0;
        if (!NT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbData, 0))) return false;
        if (!NT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0))) return false;
        hashObj.resize(objLen);
        digest.resize(hashLen);
        return NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, nullptr, 0, 0));
    }

    bool Update(const uint8_t* data, ULONG len) {
        return NT_SUCCESS(BCryptHashData(hHash, const_cast<PUCHAR>(data), len, 0));
    }

    bool Finish() {
        return NT_SUCCESS(BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0));
    }

    ~BCryptHasher() {
        if (hHash) BCryptDestroyHash(hHash);
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    }
};
} // namespace

HashResult ComputeFileHashes(
    const std::wstring& filePath,
    const std::atomic<bool>* cancelFlag,
    const std::function<void(uint64_t, uint64_t)>& progressCb) {
    HashResult res;

    HANDLE hFile = CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        res.errorMessage = "Unable to open file for reading (error " + std::to_string(GetLastError()) + ").";
        return res;
    }

    LARGE_INTEGER liSize{};
    if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < 0) {
        CloseHandle(hFile);
        res.errorMessage = "Failed to query file size.";
        return res;
    }
    const uint64_t totalSize = static_cast<uint64_t>(liSize.QuadPart);

    BCryptHasher sha, md5;
    if (!sha.Init(BCRYPT_SHA256_ALGORITHM) || !md5.Init(BCRYPT_MD5_ALGORITHM)) {
        CloseHandle(hFile);
        res.errorMessage = "Failed to initialize Windows BCrypt hash providers.";
        return res;
    }

    constexpr size_t kChunkSize = 1024 * 1024;
    std::vector<uint8_t> buffer(kChunkSize);
    uint64_t done = 0;

    while (true) {
        if (cancelFlag && cancelFlag->load()) {
            CloseHandle(hFile);
            res.errorMessage = "Scan cancelled by user.";
            return res;
        }
        DWORD readBytes = 0;
        if (!ReadFile(hFile, buffer.data(), static_cast<DWORD>(buffer.size()), &readBytes, nullptr)) {
            CloseHandle(hFile);
            res.errorMessage = "Read error while hashing file (error " + std::to_string(GetLastError()) + ").";
            return res;
        }
        if (readBytes == 0) break;

        if (!sha.Update(buffer.data(), readBytes) || !md5.Update(buffer.data(), readBytes)) {
            CloseHandle(hFile);
            res.errorMessage = "BCryptHashData failed.";
            return res;
        }
        done += readBytes;
        if (progressCb) progressCb(done, totalSize);
    }

    CloseHandle(hFile);

    if (!sha.Finish() || !md5.Finish()) {
        res.errorMessage = "BCryptFinishHash failed.";
        return res;
    }

    res.success = true;
    res.sha256 = BytesToHex(sha.digest.data(), sha.digest.size(), false);
    res.md5 = BytesToHex(md5.digest.data(), md5.digest.size(), false);
    res.bytesHashed = done;
    return res;
}

std::string ComputeSha256Memory(const uint8_t* data, size_t size) {
    BCryptHasher sha;
    if (!sha.Init(BCRYPT_SHA256_ALGORITHM)) return {};
    if (size > 0 && !sha.Update(data, static_cast<ULONG>(size))) return {};
    if (!sha.Finish()) return {};
    return BytesToHex(sha.digest.data(), sha.digest.size(), false);
}

double ComputeShannonEntropyFromCounts(const uint64_t counts[256], uint64_t totalBytes) {
    if (totalBytes == 0) return 0.0;
    double entropy = 0.0;
    const double total = static_cast<double>(totalBytes);
    for (int i = 0; i < 256; ++i) {
        if (counts[i] == 0) continue;
        double p = static_cast<double>(counts[i]) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

double ComputeShannonEntropy(const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0.0;
    uint64_t counts[256]{};
    for (size_t i = 0; i < size; ++i) {
        counts[data[i]]++;
    }
    return ComputeShannonEntropyFromCounts(counts, static_cast<uint64_t>(size));
}

bool ProtectSecretDpapi(const std::string& plaintext, std::vector<uint8_t>& encryptedOut) {
    encryptedOut.clear();
    if (plaintext.empty()) return true;
    DATA_BLOB inBlob{};
    inBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(plaintext.data()));
    inBlob.cbData = static_cast<DWORD>(plaintext.size());

    DATA_BLOB outBlob{};
    if (!CryptProtectData(&inBlob, L"NYX404_SECRET", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return false;
    }
    encryptedOut.assign(outBlob.pbData, outBlob.pbData + outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return true;
}

bool UnprotectSecretDpapi(const std::vector<uint8_t>& encrypted, std::string& plaintextOut) {
    plaintextOut.clear();
    if (encrypted.empty()) return true;
    DATA_BLOB inBlob{};
    inBlob.pbData = const_cast<BYTE*>(encrypted.data());
    inBlob.cbData = static_cast<DWORD>(encrypted.size());

    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return false;
    }
    plaintextOut.assign(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return true;
}

} // namespace nyx
