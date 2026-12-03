# ProtectIntegrity and ProtectLicenseVault

Both libraries are optional Windows x64 DLLs. They do not scan processes, block a debugger or IDE, inject code, terminate another process, reboot the machine, or trigger a bugcheck. `ProtectIntegrity` hashes a regular file with SHA-256 through Windows CNG (`BCrypt`, `BCRYPT_SHA256_ALGORITHM`). `ProtectLicenseVault` wraps opaque bytes with current-user DPAPI (`CryptProtectData` / `CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN`, no local-machine flag). DPAPI only stores the bytes. The caller still has to verify the token's Ed25519 signature and claims.

The public header is `native/include/ProtectNativeApi.h`. It is C++. The exported functions use the C ABI: `extern "C"` and `__cdecl`, which on x64 is the single Windows calling convention. Return values are `MP_Result` (`int32_t`). Names are fixed by the module definition files, with no stdcall decoration.

## Exports

`ProtectIntegrity.dll`

| Export | Role |
|---|---|
| `MP_Sha256FileW` | SHA-256 of a NUL-terminated UTF-16 path. Writes 64 lowercase hex characters and a NUL. `output_capacity` must be at least `MP_SHA256_HEX_CAPACITY` (65). |
| `MP_VerifyFileSha256W` | Compares that digest with exactly `MP_SHA256_HEX_LENGTH` (64) ASCII hex characters. The compare is over all 32 digest bytes. |
| `Java_ua_mcprotect_core_NativeIntegrity_sha256File0` | JNI for `NativeIntegrity.sha256File0`. Do not rename. |
| `Java_ua_mcprotect_core_NativeIntegrity_verifyFileSha2560` | JNI for `NativeIntegrity.verifyFileSha2560`. Do not rename. |
| `JNI_OnLoad` | Requires JNI 1.8. |

`ProtectLicenseVault.dll`

| Export | Role |
|---|---|
| `MP_ProtectLicenseToken` | DPAPI-protects 1..`MP_MAX_LICENSE_TOKEN_BYTES` (65536) bytes. |
| `MP_UnprotectLicenseToken` | DPAPI-unprotects 1..`MP_MAX_PROTECTED_TOKEN_BYTES` (69632) bytes back to at most 65536 bytes. |
| `Java_ua_mcprotect_core_NativeLicenseVault_protect0` | JNI for `NativeLicenseVault.protect0`. Do not rename. |
| `Java_ua_mcprotect_core_NativeLicenseVault_unprotect0` | JNI for `NativeLicenseVault.unprotect0`. Do not rename. |
| `JNI_OnLoad` | Requires JNI 1.8. |

`output_length` is required. Pass `output == nullptr` and `output_capacity == 0` to query the size: the call returns `MP_BUFFER_TOO_SMALL` and writes the required length. A non-null output buffer must not overlap the input. On success the output length is the DPAPI blob size or the recovered token size.

## Result codes

| Value | Name | Meaning |
|---|---|---|
| 0 | `MP_OK` | Success, or the digest matched. |
| 1 | `MP_INVALID_ARGUMENT` | Null, empty, overlapping, or badly shaped input. |
| 2 | `MP_FILE_OPEN_FAILED` | The path could not be opened or read. |
| 3 | `MP_UNSUPPORTED_FILE` | Directory, reparse point, or a handle that is not a disk file. |
| 4 | `MP_CRYPTO_FAILED` | CNG setup or hashing failed. |
| 5 | `MP_HASH_MISMATCH` | The file digest differs. This is not an I/O failure. |
| 6 | `MP_SIZE_LIMIT` | Token length is outside the limits above. |
| 7 | `MP_DPAPI_FAILED` | DPAPI rejected the blob, or it is not for this Windows user. |
| 8 | `MP_BUFFER_TOO_SMALL` | Output capacity is too small. `*output_length` holds the required size. |

Hashing streams the file in 64 KiB chunks and does not cap the file size. A path of 260 characters or more must be absolute; the DLL retries it with the `\\?\` or `\\?\UNC\` prefix. Reparse points are opened and then rejected, so a symlink or junction is not followed. The file may already be open for read, write, or delete; the digest is the bytes read from that handle.

The license blob is bound to the current user and to the fixed description and entropy in `license_vault.cpp`. Another Windows user cannot unprotect it. The DLL does not write the token to disk.

## Build

Run this from `minecraft-protect`. JDK 17 or newer must contain `include\jni.h`. Visual Studio 2026 (`v145`, MSBuild 18) is the toolset these projects use.

```powershell
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" `
  native\ProtectNative.sln /m "/t:ProtectIntegrity;ProtectLicenseVault" `
  /p:Configuration=Release /p:Platform=x64 `
  /p:JdkRoot="C:\Program Files\Java\jdk-21.0.12.1"
```

Outputs:

- `native\bin\x64\Release\ProtectIntegrity.dll`
- `native\bin\x64\Release\ProtectLicenseVault.dll`

Confirm the export names with:

```powershell
& "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\dumpbin.exe" /EXPORTS native\bin\x64\Release\ProtectIntegrity.dll
& "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\dumpbin.exe" /EXPORTS native\bin\x64\Release\ProtectLicenseVault.dll
```

If `JAVA_HOME` already points at a JDK 17+ tree, `/p:JdkRoot` can be omitted. The projects set `PrecompiledHeader` to `NotUsing` and do not define a custom `DllMain`.

## Java integration

Load each DLL only from an explicit directory of regular files:

```text
java -Dmcprotect.native.dir=<absolute directory containing the two DLLs> ...
```

`NativeLibraryLoader` refuses a missing file or a symbolic link. Without the property, SHA-256 stays in Java. If the property is set and a DLL is missing or fails to load, loading fails instead of falling back. `NativeIntegrity.verifySha256` returns false for a digest mismatch and throws `IOException` when the file cannot be hashed. `NativeLicenseVault.unprotect` throws `GeneralSecurityException` when DPAPI rejects the blob.

These development DLLs are not Authenticode-signed. Sign them, or ship them inside a signed payload and verify that payload, before pointing `mcprotect.native.dir` at a directory you do not control.

## Smoke check

After the Release x64 build, from `minecraft-protect` with the project classes and `native\tests` on the classpath:

```powershell
& "C:\Program Files\Java\jdk-21.0.12.1\bin\java.exe" -cp "build\classes;native\tests" ua.mcprotect.core.NativeSmoke native\bin\x64\Release
```

The check expects the SHA-256 known answer of the bytes `abc` (`ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`), a changed-file mismatch, a current-user DPAPI round-trip, and rejection of a modified DPAPI blob. It does not persist a token.
