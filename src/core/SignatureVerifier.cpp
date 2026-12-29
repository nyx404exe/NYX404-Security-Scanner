#include "core/SignatureVerifier.h"
#include "core/Utils.h"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <vector>

namespace nyx {

namespace {

std::string CertNameToUtf8(PCCERT_CONTEXT ctx, DWORD type, DWORD flags) {
    if (!ctx) return {};
    DWORD chars = CertGetNameStringW(ctx, type, flags, nullptr, nullptr, 0);
    if (chars <= 1) return {};
    std::wstring buf(chars, L'\0');
    CertGetNameStringW(ctx, type, flags, nullptr, buf.data(), chars);
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return WideToUtf8(buf);
}

std::string FormatThumbprint(PCCERT_CONTEXT ctx) {
    if (!ctx) return {};
    BYTE hash[20]{};
    DWORD cb = sizeof(hash);
    if (!CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, hash, &cb)) return {};
    return BytesToHex(hash, cb, true);
}

std::string FormatSerialNumber(const CRYPT_INTEGER_BLOB& serial) {
    if (!serial.pbData || serial.cbData == 0) return {};
    std::vector<uint8_t> rev(serial.cbData);
    for (DWORD i = 0; i < serial.cbData; ++i) {
        rev[i] = serial.pbData[serial.cbData - 1 - i];
    }
    return BytesToHex(rev.data(), rev.size(), true);
}

std::string WinTrustErrorDescription(LONG status) {
    switch (static_cast<DWORD>(status)) {
        case ERROR_SUCCESS:               return "Valid & Trusted Signature";
        case TRUST_E_NOSIGNATURE:         return "Not Digitally Signed";
        case TRUST_E_EXPLICIT_DISTRUST:   return "Signature Explicitly Distrusted";
        case TRUST_E_SUBJECT_NOT_TRUSTED: return "Signature Subject Not Trusted";
        case CRYPT_E_SECURITY_SETTINGS:   return "Blocked by Security Policy";
        case CERT_E_EXPIRED:              return "Certificate Expired";
        case CERT_E_REVOKED:              return "Certificate Revoked";
        case TRUST_E_BAD_DIGEST:          return "Invalid Signature Digest (File Modified/Corrupted)";
        case CERT_E_UNTRUSTEDROOT:        return "Untrusted Root Certificate";
        case CERT_E_CHAINING:             return "Certificate Chain Incomplete";
        default: {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "Verification Failed (0x%08lX)", static_cast<unsigned long>(status));
            return buf;
        }
    }
}

void ExtractCertDetailsFromSigner(PCCERT_CONTEXT cert, CertificateInfo& out) {
    if (!cert) return;
    out.subject = CertNameToUtf8(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0);
    out.issuer = CertNameToUtf8(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG);
    out.serialNumber = FormatSerialNumber(cert->pCertInfo->SerialNumber);
    out.thumbprint = FormatThumbprint(cert);

    uint64_t nb = (static_cast<uint64_t>(cert->pCertInfo->NotBefore.dwHighDateTime) << 32) | cert->pCertInfo->NotBefore.dwLowDateTime;
    uint64_t na = (static_cast<uint64_t>(cert->pCertInfo->NotAfter.dwHighDateTime) << 32) | cert->pCertInfo->NotAfter.dwLowDateTime;
    out.notBefore = FileTimeToUtcString(nb);
    out.notAfter = FileTimeToUtcString(na);

    if (cert->pCertInfo->Subject.cbData == cert->pCertInfo->Issuer.cbData &&
        std::memcmp(cert->pCertInfo->Subject.pbData, cert->pCertInfo->Issuer.pbData, cert->pCertInfo->Subject.cbData) == 0) {
        out.isSelfSigned = true;
    }
}

void ExtractEmbeddedCert(const std::wstring& filePath, CertificateInfo& out) {
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD encoding = 0, contentType = 0, formatType = 0;

    if (!CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            filePath.c_str(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &encoding,
            &contentType,
            &formatType,
            &hStore,
            &hMsg,
            nullptr)) {
        return;
    }

    if (hMsg && hStore) {
        DWORD signerInfoSize = 0;
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize) && signerInfoSize > 0) {
            std::vector<uint8_t> buf(signerInfoSize);
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &signerInfoSize)) {
                auto* signerInfo = reinterpret_cast<PCMSG_SIGNER_INFO>(buf.data());
                CERT_INFO ci{};
                ci.Issuer = signerInfo->Issuer;
                ci.SerialNumber = signerInfo->SerialNumber;
                PCCERT_CONTEXT cert = CertFindCertificateInStore(
                    hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                if (cert) {
                    ExtractCertDetailsFromSigner(cert, out);
                    CertFreeCertificateContext(cert);
                }
            }
        }
    }

    if (hStore) CertCloseStore(hStore, 0);
    if (hMsg) CryptMsgClose(hMsg);
}

} // namespace

SignatureInfo SignatureVerifier::VerifyFile(const std::wstring& filePath) {
    SignatureInfo info;
    info.checked = true;

    WINTRUST_FILE_INFO fileData{};
    fileData.cbStruct = sizeof(fileData);
    fileData.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA wtData{};
    wtData.cbStruct = sizeof(wtData);
    wtData.dwUIChoice = WTD_UI_NONE;
    wtData.fdwRevocationChecks = WTD_REVOKE_NONE; // avoids network hangs on offline machines
    wtData.dwUnionChoice = WTD_CHOICE_FILE;
    wtData.pFile = &fileData;
    wtData.dwStateAction = WTD_STATEACTION_VERIFY;
    wtData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policyGuid, &wtData);

    // Extract signer from provider state if available
    if (wtData.hWVTStateData != nullptr) {
        CRYPT_PROVIDER_DATA* provData = WTHelperProvDataFromStateData(wtData.hWVTStateData);
        if (provData) {
            CRYPT_PROVIDER_SGNR* sgnr = WTHelperGetProvSignerFromChain(provData, 0, FALSE, 0);
            if (sgnr && sgnr->csCertChain > 0 && sgnr->pasCertChain && sgnr->pasCertChain[0].pCert) {
                ExtractCertDetailsFromSigner(sgnr->pasCertChain[0].pCert, info.signer);
                info.isSigned = true;
            }
        }
    }

    wtData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &wtData);

    if (status == ERROR_SUCCESS) {
        info.isSigned = true;
        info.isTrusted = true;
        info.statusText = "Valid & Trusted Signature (Embedded)";
        if (info.signer.subject.empty()) ExtractEmbeddedCert(filePath, info.signer);
        return info;
    }

    // If embedded signature wasn't found, check Windows Security Catalogs (for OS binaries)
    if (static_cast<DWORD>(status) == TRUST_E_NOSIGNATURE) {
        HCATADMIN hCatAdmin = nullptr;
        if (CryptCATAdminAcquireContext2(&hCatAdmin, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) {
            HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile != INVALID_HANDLE_VALUE) {
                DWORD hashLen = 0;
                CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hashLen, nullptr, 0);
                if (hashLen > 0 && hashLen <= 128) {
                    std::vector<BYTE> hashBuf(hashLen);
                    if (CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hashLen, hashBuf.data(), 0)) {
                        HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBuf.data(), hashLen, 0, nullptr);
                        if (hCatInfo) {
                            CATALOG_INFO catInfo{};
                            catInfo.cbStruct = sizeof(catInfo);
                            if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
                                std::wstring hashTag = Utf8ToWide(BytesToHex(hashBuf.data(), hashBuf.size(), true));
                                WINTRUST_CATALOG_INFO wci{};
                                wci.cbStruct = sizeof(wci);
                                wci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
                                wci.pcwszMemberFilePath = filePath.c_str();
                                wci.pcwszMemberTag = hashTag.c_str();
                                wci.hMemberFile = hFile;
                                wci.pbCalculatedFileHash = hashBuf.data();
                                wci.cbCalculatedFileHash = hashLen;

                                WINTRUST_DATA catWt{};
                                catWt.cbStruct = sizeof(catWt);
                                catWt.dwUIChoice = WTD_UI_NONE;
                                catWt.fdwRevocationChecks = WTD_REVOKE_NONE;
                                catWt.dwUnionChoice = WTD_CHOICE_CATALOG;
                                catWt.pCatalog = &wci;
                                catWt.dwStateAction = WTD_STATEACTION_VERIFY;
                                catWt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

                                LONG catStatus = WinVerifyTrust(nullptr, &policyGuid, &catWt);
                                if (catWt.hWVTStateData) {
                                    CRYPT_PROVIDER_DATA* provData = WTHelperProvDataFromStateData(catWt.hWVTStateData);
                                    if (provData) {
                                        CRYPT_PROVIDER_SGNR* sgnr = WTHelperGetProvSignerFromChain(provData, 0, FALSE, 0);
                                        if (sgnr && sgnr->csCertChain > 0 && sgnr->pasCertChain && sgnr->pasCertChain[0].pCert) {
                                            ExtractCertDetailsFromSigner(sgnr->pasCertChain[0].pCert, info.signer);
                                        }
                                    }
                                }
                                catWt.dwStateAction = WTD_STATEACTION_CLOSE;
                                WinVerifyTrust(nullptr, &policyGuid, &catWt);

                                info.isSigned = true;
                                info.isCatalogSigned = true;
                                info.winTrustError = static_cast<uint32_t>(catStatus);
                                if (catStatus == ERROR_SUCCESS) {
                                    info.isTrusted = true;
                                    info.statusText = "Valid & Trusted Signature (Windows Catalog)";
                                } else {
                                    info.statusText = WinTrustErrorDescription(catStatus);
                                }
                                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                                CloseHandle(hFile);
                                CryptCATAdminReleaseContext(hCatAdmin, 0);
                                return info;
                            }
                            CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                        }
                    }
                }
                CloseHandle(hFile);
            }
            CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    info.winTrustError = static_cast<uint32_t>(status);
    if (static_cast<DWORD>(status) != TRUST_E_NOSIGNATURE) {
        info.isSigned = true;
        if (info.signer.subject.empty()) ExtractEmbeddedCert(filePath, info.signer);
    }
    if (static_cast<DWORD>(status) == CERT_E_EXPIRED) info.isExpired = true;
    if (static_cast<DWORD>(status) == CERT_E_REVOKED) info.isRevoked = true;
    info.statusText = WinTrustErrorDescription(status);
    return info;
}

} // namespace nyx
