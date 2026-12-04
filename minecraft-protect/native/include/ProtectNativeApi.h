#pragma once

#include <cstdint>

// C++ header. The functions below use the C ABI: extern "C", __cdecl, x64 only.
// MP_Result is a 32-bit integer. JNI entry points are not declared here.
enum MP_Result : std::int32_t {
    MP_OK = 0,
    MP_INVALID_ARGUMENT = 1,
    MP_FILE_OPEN_FAILED = 2,
    MP_UNSUPPORTED_FILE = 3,
    MP_CRYPTO_FAILED = 4,
    MP_HASH_MISMATCH = 5,
    MP_SIZE_LIMIT = 6,
    MP_DPAPI_FAILED = 7,
    MP_BUFFER_TOO_SMALL = 8,
};

static_assert(sizeof(MP_Result) == sizeof(std::int32_t), "MP_Result must stay a 32-bit ABI value");

// These match NativeLicenseVault and the SHA-256 hex string returned to Java.
constexpr std::uint32_t MP_SHA256_DIGEST_BYTES = 32;
constexpr std::uint32_t MP_SHA256_HEX_LENGTH = MP_SHA256_DIGEST_BYTES * 2;
constexpr std::uint32_t MP_SHA256_HEX_CAPACITY = MP_SHA256_HEX_LENGTH + 1;
constexpr std::uint32_t MP_MAX_LICENSE_TOKEN_BYTES = 64u * 1024u;
constexpr std::uint32_t MP_MAX_PROTECTED_TOKEN_BYTES = MP_MAX_LICENSE_TOKEN_BYTES + 4096u;

static_assert(MP_SHA256_HEX_LENGTH == 64, "Java compares a 64-character SHA-256 hex string");

#if defined(PROTECT_INTEGRITY_EXPORTS)
#define MP_INTEGRITY_API __declspec(dllexport)
#else
#define MP_INTEGRITY_API __declspec(dllimport)
#endif

#if defined(PROTECT_LICENSE_VAULT_EXPORTS)
#define MP_LICENSE_API __declspec(dllexport)
#else
#define MP_LICENSE_API __declspec(dllimport)
#endif

extern "C" {

// Computes a lowercase 64-character SHA-256 digest for a regular, non-reparse file.
MP_INTEGRITY_API MP_Result __cdecl MP_Sha256FileW(
    const wchar_t* path,
    char* output_hex,
    std::uint32_t output_capacity);

// Compares a file digest with exactly 64 ASCII hexadecimal characters.
MP_INTEGRITY_API MP_Result __cdecl MP_VerifyFileSha256W(
    const wchar_t* path,
    const char* expected_hex,
    std::uint32_t expected_length);

// Protects/unprotects opaque signed-token bytes using current-user Windows DPAPI.
// Set output_capacity to zero and output to nullptr to query the required capacity.
MP_LICENSE_API MP_Result __cdecl MP_ProtectLicenseToken(
    const std::uint8_t* input,
    std::uint32_t input_length,
    std::uint8_t* output,
    std::uint32_t output_capacity,
    std::uint32_t* output_length);

MP_LICENSE_API MP_Result __cdecl MP_UnprotectLicenseToken(
    const std::uint8_t* input,
    std::uint32_t input_length,
    std::uint8_t* output,
    std::uint32_t output_capacity,
    std::uint32_t* output_length);

}
