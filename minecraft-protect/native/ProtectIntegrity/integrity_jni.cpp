#include "ProtectNativeApi.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <jni.h>

#include <array>
#include <string>

namespace {
void throw_io(JNIEnv* env, const char* message) {
    jclass exception = env->FindClass("java/io/IOException");
    if (exception != nullptr) {
        env->ThrowNew(exception, message);
    }
}
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    if (vm == nullptr) return JNI_ERR;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_8) != JNI_OK || env == nullptr) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_8;
}

extern "C" JNIEXPORT jstring JNICALL
Java_ua_mcprotect_core_NativeIntegrity_sha256File0(JNIEnv* env, jclass, jstring java_path) {
    if (java_path == nullptr) {
        throw_io(env, "Native integrity check received an empty path.");
        return nullptr;
    }
    const jsize length = env->GetStringLength(java_path);
    const jchar* characters = env->GetStringChars(java_path, nullptr);
    if (characters == nullptr) {
        return nullptr;
    }

    std::wstring path(reinterpret_cast<const wchar_t*>(characters), static_cast<std::size_t>(length));
    env->ReleaseStringChars(java_path, characters);
    if (path.empty() || path.find(L'\0') != std::wstring::npos) {
        throw_io(env, "Native integrity check received an invalid path.");
        return nullptr;
    }

    std::array<char, 65> digest{};
    const MP_Result result = MP_Sha256FileW(path.c_str(), digest.data(), static_cast<std::uint32_t>(digest.size()));
    if (result != MP_OK) {
        SecureZeroMemory(digest.data(), digest.size());
        throw_io(env, "Native SHA-256 file verification failed.");
        return nullptr;
    }
    jstring encoded = env->NewStringUTF(digest.data());
    SecureZeroMemory(digest.data(), digest.size());
    return encoded;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_ua_mcprotect_core_NativeIntegrity_verifyFileSha2560(
    JNIEnv* env, jclass, jstring java_path, jstring java_expected) {
    if (java_path == nullptr || java_expected == nullptr) {
        throw_io(env, "Native integrity check received incomplete input.");
        return JNI_FALSE;
    }
    const jsize path_length = env->GetStringLength(java_path);
    const jchar* path_characters = env->GetStringChars(java_path, nullptr);
    if (path_characters == nullptr) return JNI_FALSE;
    std::wstring path(reinterpret_cast<const wchar_t*>(path_characters), static_cast<std::size_t>(path_length));
    env->ReleaseStringChars(java_path, path_characters);

    const jsize expected_length = env->GetStringLength(java_expected);
    if (expected_length != 64 || path.empty() || path.find(L'\0') != std::wstring::npos) {
        throw_io(env, "Native integrity check received invalid input.");
        return JNI_FALSE;
    }
    const jchar* expected_characters = env->GetStringChars(java_expected, nullptr);
    if (expected_characters == nullptr) return JNI_FALSE;
    std::array<char, 64> expected{};
    bool ascii = true;
    for (jsize i = 0; i < expected_length; ++i) {
        if (expected_characters[i] > 0x7f) {
            ascii = false;
            break;
        }
        expected[static_cast<std::size_t>(i)] = static_cast<char>(expected_characters[i]);
    }
    env->ReleaseStringChars(java_expected, expected_characters);
    if (!ascii) {
        throw_io(env, "Native integrity check received a non-ASCII digest.");
        return JNI_FALSE;
    }

    const MP_Result result = MP_VerifyFileSha256W(path.c_str(), expected.data(),
                                                   static_cast<std::uint32_t>(expected.size()));
    SecureZeroMemory(expected.data(), expected.size());
    if (result == MP_OK) return JNI_TRUE;
    if (result == MP_HASH_MISMATCH) return JNI_FALSE;
    throw_io(env, "Native SHA-256 verification could not read or validate the file.");
    return JNI_FALSE;
}
