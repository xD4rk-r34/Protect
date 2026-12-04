#include "ProtectNativeApi.h"

#include <Windows.h>
#include <bcrypt.h>

#include <array>
#include <string>
#include <vector>

#pragma comment(lib, "Bcrypt.lib")

namespace {
constexpr ULONG kDigestLength = MP_SHA256_DIGEST_BYTES;
constexpr std::uint32_t kHexLength = MP_SHA256_HEX_LENGTH;
constexpr DWORD kChunkSize = 64 * 1024;
constexpr std::size_t kMaxPathChars = 32767;
constexpr char kHex[] = "0123456789abcdef";

class AlgorithmHandle final {
public:
    ~AlgorithmHandle() { close(); }
    void adopt(BCRYPT_ALG_HANDLE value) { value_ = value; }
    BCRYPT_ALG_HANDLE get() const { return value_; }
    NTSTATUS close() {
        if (value_ == nullptr) return 0;
        const BCRYPT_ALG_HANDLE handle = value_;
        value_ = nullptr;
        return BCryptCloseAlgorithmProvider(handle, 0);
    }

private:
    BCRYPT_ALG_HANDLE value_ = nullptr;
};

class HashHandle final {
public:
    ~HashHandle() { close(); }
    void adopt(BCRYPT_HASH_HANDLE value) { value_ = value; }
    BCRYPT_HASH_HANDLE get() const { return value_; }
    NTSTATUS close() {
        if (value_ == nullptr) return 0;
        const BCRYPT_HASH_HANDLE handle = value_;
        value_ = nullptr;
        return BCryptDestroyHash(handle);
    }

private:
    BCRYPT_HASH_HANDLE value_ = nullptr;
};

class FileHandle final {
public:
    explicit FileHandle(HANDLE value) : value_(value) {}
    ~FileHandle() { close(); }
    HANDLE get() const { return value_; }
    bool close() {
        if (value_ == INVALID_HANDLE_VALUE) return true;
        const HANDLE handle = value_;
        value_ = INVALID_HANDLE_VALUE;
        return CloseHandle(handle) != FALSE;
    }

private:
    HANDLE value_;
};

MP_Result open_path(const wchar_t* path, std::wstring& opened) {
    if (path == nullptr) return MP_INVALID_ARGUMENT;
    const std::size_t length = wcsnlen(path, kMaxPathChars + 1);
    if (length == 0 || length > kMaxPathChars) return MP_INVALID_ARGUMENT;
    const bool already_extended = length >= 4 && path[0] == L'\\' && path[1] == L'\\'
        && path[2] == L'?' && path[3] == L'\\';
    const bool unc = length >= 2 && path[0] == L'\\' && path[1] == L'\\';
    const bool drive = length >= 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/');
    try {
        if (!already_extended && length >= MAX_PATH && (unc || drive)) {
            opened = unc ? L"\\\\?\\UNC\\" : L"\\\\?\\";
            opened.append(unc ? path + 2 : path);
            for (wchar_t& ch : opened) {
                if (ch == L'/') ch = L'\\';
            }
        } else if (!already_extended && length >= MAX_PATH) {
            return MP_INVALID_ARGUMENT;
        } else {
            opened.assign(path, length);
        }
    } catch (...) {
        return MP_FILE_OPEN_FAILED;
    }
    return MP_OK;
}

bool rejected_file(const FILE_ATTRIBUTE_TAG_INFO& attributes) {
    return (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0
        || attributes.ReparseTag != 0;
}

MP_Result compute_digest(const wchar_t* path, std::array<UCHAR, kDigestLength>& digest) {
    std::wstring opened;
    const MP_Result opened_result = open_path(path, opened);
    if (opened_result != MP_OK) return opened_result;

    FileHandle file(CreateFileW(opened.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) {
        const DWORD attributes = GetFileAttributesW(opened.c_str());
        if (attributes != INVALID_FILE_ATTRIBUTES
            && (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            return MP_UNSUPPORTED_FILE;
        }
        return MP_FILE_OPEN_FAILED;
    }

    FILE_ATTRIBUTE_TAG_INFO attributes{};
    const BOOL got_attributes = GetFileInformationByHandleEx(
        file.get(), FileAttributeTagInfo, &attributes, sizeof(attributes));
    if (!got_attributes) {
        BY_HANDLE_FILE_INFORMATION fallback{};
        if (!GetFileInformationByHandle(file.get(), &fallback)) {
            file.close();
            return MP_FILE_OPEN_FAILED;
        }
        attributes.FileAttributes = fallback.dwFileAttributes;
        attributes.ReparseTag = 0;
    }
    const DWORD file_type = GetFileType(file.get());
    if (file_type == FILE_TYPE_UNKNOWN && GetLastError() != NO_ERROR) {
        file.close();
        return MP_FILE_OPEN_FAILED;
    }
    if (rejected_file(attributes) || file_type != FILE_TYPE_DISK) {
        file.close();
        return MP_UNSUPPORTED_FILE;
    }

    AlgorithmHandle algorithm;
    BCRYPT_ALG_HANDLE algorithm_raw = nullptr;
    const NTSTATUS open_status = BCryptOpenAlgorithmProvider(
        &algorithm_raw, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(open_status) || algorithm_raw == nullptr) {
        if (algorithm_raw != nullptr) BCryptCloseAlgorithmProvider(algorithm_raw, 0);
        file.close();
        return MP_CRYPTO_FAILED;
    }
    algorithm.adopt(algorithm_raw);

    ULONG hash_length = 0;
    ULONG hash_length_read = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(algorithm.get(), BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&hash_length), sizeof(hash_length), &hash_length_read, 0))
        || hash_length_read != sizeof(hash_length) || hash_length != kDigestLength) {
        if (!BCRYPT_SUCCESS(algorithm.close())) {
            file.close();
        }
        return MP_CRYPTO_FAILED;
    }

    ULONG object_length = 0;
    ULONG returned = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(algorithm.get(), BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_length), sizeof(object_length), &returned, 0))
        || returned != sizeof(object_length) || object_length == 0 || object_length > 4096) {
        algorithm.close();
        file.close();
        return MP_CRYPTO_FAILED;
    }

    std::vector<UCHAR> hash_object;
    try {
        hash_object.resize(object_length);
    } catch (...) {
        algorithm.close();
        file.close();
        return MP_CRYPTO_FAILED;
    }

    HashHandle hash;
    BCRYPT_HASH_HANDLE hash_raw = nullptr;
    const NTSTATUS create_status = BCryptCreateHash(
        algorithm.get(), &hash_raw, hash_object.data(), object_length, nullptr, 0, 0);
    if (!BCRYPT_SUCCESS(create_status) || hash_raw == nullptr) {
        if (hash_raw != nullptr) BCryptDestroyHash(hash_raw);
        SecureZeroMemory(hash_object.data(), hash_object.size());
        algorithm.close();
        file.close();
        return MP_CRYPTO_FAILED;
    }
    hash.adopt(hash_raw);

    std::array<UCHAR, kChunkSize> chunk{};
    auto release = [&](MP_Result outcome) {
        const NTSTATUS destroy_status = hash.close();
        SecureZeroMemory(hash_object.data(), hash_object.size());
        const NTSTATUS provider_status = algorithm.close();
        SecureZeroMemory(chunk.data(), chunk.size());
        const bool file_closed = file.close();
        if (outcome != MP_OK) {
            SecureZeroMemory(digest.data(), digest.size());
            return outcome;
        }
        if (!BCRYPT_SUCCESS(destroy_status) || !BCRYPT_SUCCESS(provider_status)) {
            SecureZeroMemory(digest.data(), digest.size());
            return MP_CRYPTO_FAILED;
        }
        if (!file_closed) {
            SecureZeroMemory(digest.data(), digest.size());
            return MP_FILE_OPEN_FAILED;
        }
        return MP_OK;
    };

    DWORD bytes_read = 0;
    for (;;) {
        if (!ReadFile(file.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &bytes_read, nullptr)) {
            return release(MP_FILE_OPEN_FAILED);
        }
        if (bytes_read == 0) break;
        if (bytes_read > chunk.size()) return release(MP_FILE_OPEN_FAILED);
        if (!BCRYPT_SUCCESS(BCryptHashData(hash.get(), chunk.data(), bytes_read, 0))) {
            return release(MP_CRYPTO_FAILED);
        }
    }

    const NTSTATUS finish_status = BCryptFinishHash(hash.get(), digest.data(), kDigestLength, 0);
    if (!BCRYPT_SUCCESS(finish_status)) return release(MP_CRYPTO_FAILED);
    return release(MP_OK);
}

int hex_value(unsigned char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}
} // namespace

MP_Result __cdecl MP_Sha256FileW(const wchar_t* path, char* output_hex, std::uint32_t output_capacity) {
    if (output_hex == nullptr || output_capacity < MP_SHA256_HEX_CAPACITY) {
        return MP_INVALID_ARGUMENT;
    }
    output_hex[0] = '\0';
    std::array<UCHAR, kDigestLength> digest{};
    const MP_Result result = compute_digest(path, digest);
    if (result != MP_OK) {
        SecureZeroMemory(digest.data(), digest.size());
        return result;
    }
    for (std::size_t i = 0; i < digest.size(); ++i) {
        output_hex[i * 2] = kHex[digest[i] >> 4];
        output_hex[i * 2 + 1] = kHex[digest[i] & 0x0f];
    }
    output_hex[kHexLength] = '\0';
    SecureZeroMemory(digest.data(), digest.size());
    return MP_OK;
}

MP_Result __cdecl MP_VerifyFileSha256W(
    const wchar_t* path, const char* expected_hex, std::uint32_t expected_length) {
    if (expected_hex == nullptr || expected_length != kHexLength) {
        return MP_INVALID_ARGUMENT;
    }

    std::array<UCHAR, kDigestLength> expected{};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const int high = hex_value(static_cast<unsigned char>(expected_hex[i * 2]));
        const int low = hex_value(static_cast<unsigned char>(expected_hex[i * 2 + 1]));
        if (high < 0 || low < 0) {
            SecureZeroMemory(expected.data(), expected.size());
            return MP_INVALID_ARGUMENT;
        }
        expected[i] = static_cast<UCHAR>((high << 4) | low);
    }

    std::array<UCHAR, kDigestLength> actual{};
    const MP_Result result = compute_digest(path, actual);
    if (result != MP_OK) {
        SecureZeroMemory(expected.data(), expected.size());
        SecureZeroMemory(actual.data(), actual.size());
        return result;
    }

    UCHAR difference = 0;
    for (std::size_t i = 0; i < actual.size(); ++i) {
        difference |= static_cast<UCHAR>(actual[i] ^ expected[i]);
    }
    SecureZeroMemory(expected.data(), expected.size());
    SecureZeroMemory(actual.data(), actual.size());
    return difference == 0 ? MP_OK : MP_HASH_MISMATCH;
}
