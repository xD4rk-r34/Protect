#include "ProtectNativeApi.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <jni.h>

#include <cstdint>
#include <vector>

namespace {
void throw_security(JNIEnv* env, const char* message) {
    if (env == nullptr || env->ExceptionCheck()) return;
    jclass exception = env->FindClass("java/security/GeneralSecurityException");
    if (exception == nullptr || env->ExceptionCheck()) return;
    env->ThrowNew(exception, message);
}

struct SecretBuffer {
    std::vector<std::uint8_t> bytes;
    ~SecretBuffer() {
        if (!bytes.empty()) SecureZeroMemory(bytes.data(), bytes.size());
    }
    SecretBuffer() = default;
    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;
};

jbyteArray transform(JNIEnv* env, jbyteArray token, bool protect) {
    if (env == nullptr || env->ExceptionCheck()) return nullptr;
    const char* failure = protect
        ? "Could not protect the license token for this Windows user."
        : "Could not unlock the license token for this Windows user.";
    if (token == nullptr) {
        throw_security(env, "License token is missing.");
        return nullptr;
    }
    const jsize length = env->GetArrayLength(token);
    if (env->ExceptionCheck()) return nullptr;
    const jsize limit = protect
        ? static_cast<jsize>(MP_MAX_LICENSE_TOKEN_BYTES)
        : static_cast<jsize>(MP_MAX_PROTECTED_TOKEN_BYTES);
    if (length <= 0 || length > limit) {
        throw_security(env, "License token has an invalid size.");
        return nullptr;
    }

    SecretBuffer input;
    SecretBuffer output;
    try {
        input.bytes.resize(static_cast<std::size_t>(length));
        output.bytes.resize(MP_MAX_PROTECTED_TOKEN_BYTES);
    } catch (...) {
        throw_security(env, "License token is too large to process.");
        return nullptr;
    }

    env->GetByteArrayRegion(token, 0, length, reinterpret_cast<jbyte*>(input.bytes.data()));
    if (env->ExceptionCheck()) return nullptr;

    std::uint32_t output_length = 0;
    const std::uint32_t input_length = static_cast<std::uint32_t>(input.bytes.size());
    const std::uint32_t output_capacity = static_cast<std::uint32_t>(output.bytes.size());
    const MP_Result result = protect
        ? MP_ProtectLicenseToken(input.bytes.data(), input_length, output.bytes.data(),
                                 output_capacity, &output_length)
        : MP_UnprotectLicenseToken(input.bytes.data(), input_length, output.bytes.data(),
                                   output_capacity, &output_length);
    SecureZeroMemory(input.bytes.data(), input.bytes.size());
    if (env->ExceptionCheck()) return nullptr;
    if (result != MP_OK || output_length == 0 || output_length > output_capacity) {
        throw_security(env, failure);
        return nullptr;
    }

    jbyteArray result_array = env->NewByteArray(static_cast<jsize>(output_length));
    if (result_array == nullptr || env->ExceptionCheck()) return nullptr;
    env->SetByteArrayRegion(result_array, 0, static_cast<jsize>(output_length),
                            reinterpret_cast<const jbyte*>(output.bytes.data()));
    if (env->ExceptionCheck()) return nullptr;
    return result_array;
}
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_ua_mcprotect_core_NativeLicenseVault_protect0(JNIEnv* env, jclass, jbyteArray token) {
    try {
        return transform(env, token, true);
    } catch (...) {
        if (env != nullptr && !env->ExceptionCheck()) {
            throw_security(env, "Could not protect the license token for this Windows user.");
        }
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_ua_mcprotect_core_NativeLicenseVault_unprotect0(JNIEnv* env, jclass, jbyteArray token) {
    try {
        return transform(env, token, false);
    } catch (...) {
        if (env != nullptr && !env->ExceptionCheck()) {
            throw_security(env, "Could not unlock the license token for this Windows user.");
        }
        return nullptr;
    }
}
