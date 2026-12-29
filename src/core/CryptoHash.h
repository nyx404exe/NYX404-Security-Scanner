#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace nyx {

struct HashResult {
    bool success = false;
    std::string sha256;
    std::string md5;
    uint64_t bytesHashed = 0;
    std::string errorMessage;
};

// Computes SHA256 and MD5 in a single sequential read-only pass using Windows BCrypt.
// Handles multi-GB files with constant memory (1 MB buffer) and cancellation support.
HashResult ComputeFileHashes(
    const std::wstring& filePath,
    const std::atomic<bool>* cancelFlag = nullptr,
    const std::function<void(uint64_t done, uint64_t total)>& progressCb = nullptr);

// In-memory SHA256 helper (useful for unit tests and quick buffers)
std::string ComputeSha256Memory(const uint8_t* data, size_t size);

// Shannon entropy (0.0 to 8.0 bits/byte)
double ComputeShannonEntropy(const uint8_t* data, size_t size);
double ComputeShannonEntropyFromCounts(const uint64_t counts[256], uint64_t totalBytes);

// Windows DPAPI protection for secrets (e.g. VirusTotal API key)
bool ProtectSecretDpapi(const std::string& plaintext, std::vector<uint8_t>& encryptedOut);
bool UnprotectSecretDpapi(const std::vector<uint8_t>& encrypted, std::string& plaintextOut);

} // namespace nyx
