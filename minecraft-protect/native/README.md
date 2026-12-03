# Native helpers

`ProtectDesktop` is the native C++ Windows GUI. It provides the welcome screen, three Apple-inspired glass-style tabs, JAR selection/drag-and-drop, output/map selection, and a local run action for the project's existing JAR protection engine. The GUI itself is C++; the transformation engine remains the bundled Java/ASM implementation so resource preservation and bytecode verification keep the behavior already implemented by the project. Package `MinecraftProtect.jar` and the four ASM JARs beside `MinecraftProtect.exe` under a `lib` directory, then install Java 17+.

The desktop uses Windows system fonts (`Segoe UI` / `Segoe Script`) and the DWM transient-window backdrop where supported. Apple SF fonts are not redistributed.

This Visual Studio solution builds two optional Windows x64 JNI libraries. Neither DLL scans processes, blocks IDE/debugger use, injects into another process, or performs system actions.

- `ProtectIntegrity.dll` computes SHA-256 from a regular, non-reparse file using Windows CNG. `SignedManifestVerifier` uses it when `mcprotect.native.dir` is explicitly set; Java SHA-256 remains the portable fallback. The Ed25519 manifest signature remains the trust anchor, so callers must verify the signed manifest before trusting any expected digest.
- `ProtectLicenseVault.dll` protects opaque signed-token bytes at rest with current-user DPAPI. Java must still verify the token's Ed25519 signature and claims after unprotecting it. The token is readable only in the same Windows user context. This does not create a licensing service or make client-side checks unpatchable.

The project sets `PrecompiledHeader` to `NotUsing` in both DLL projects, avoiding the `C1010` PCH mismatch. No custom `DllMain` is needed; Windows uses the normal CRT entrypoint.

## Build

Open `ProtectNative.sln` in Visual Studio and build `Release | x64`. JNI headers come from a JDK 17 or newer. Set `JdkRoot` when `JAVA_HOME` is empty. From `minecraft-protect`, this builds only the two DLLs:

```powershell
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" `
  native\ProtectNative.sln /m "/t:ProtectIntegrity;ProtectLicenseVault" `
  /p:Configuration=Release /p:Platform=x64 `
  /p:JdkRoot="C:\Program Files\Java\jdk-21.0.12.1"
```

`ProtectIntegrity.dll` and `ProtectLicenseVault.dll` are written to `native\bin\x64\Release`. The C ABI, export names, buffer sizes, and the `-Dmcprotect.native.dir` load rules are in `DLL-INTEGRATION.md`.

To opt into the DLLs, start the Java process with `-Dmcprotect.native.dir=<absolute DLL directory>`. Without that property the artifact verifier uses Java hashing. If the property is supplied and a DLL is missing or fails to load, loading fails explicitly instead of silently falling back.

The local development DLLs are not Authenticode-signed. Before public distribution, sign them with the project's release certificate or include them in a signed payload and verify that payload before loading. Only point `mcprotect.native.dir` at a directory you control.

## Smoke check

Compile the Java sources and `native\tests\NativeSmoke.java`, then run `ua.mcprotect.core.NativeSmoke` with the DLL directory as its only argument. The smoke check covers a SHA-256 known answer, changed file bytes, DPAPI token round-trip, and rejection of a modified DPAPI blob. DPAPI tests use the current Windows account and do not export or persist a token.
