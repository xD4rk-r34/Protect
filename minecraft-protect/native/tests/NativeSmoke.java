package ua.mcprotect.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Arrays;
import java.util.HexFormat;

public final class NativeSmoke {
    private NativeSmoke() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: NativeSmoke <native-dll-directory>");
        }
        System.setProperty("mcprotect.native.dir", Path.of(args[0]).toAbsolutePath().toString());
        if (!NativeIntegrity.isNativeAvailable() || !NativeLicenseVault.isAvailable()) {
            throw new AssertionError("Expected both native libraries to load.");
        }

        Path file = Files.createTempFile("minecraft-protect-native-smoke-", ".txt");
        try {
            Files.writeString(file, "abc", StandardCharsets.US_ASCII);
            String first = NativeIntegrity.sha256(file);
            if (!"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".equals(first)) {
                throw new AssertionError("Native SHA-256 known-answer check failed: " + first);
            }
            Files.writeString(file, "abd", StandardCharsets.US_ASCII);
            if (first.equals(NativeIntegrity.sha256(file))) {
                throw new AssertionError("Native hash did not detect changed file contents.");
            }
            verifySignedArtifactWithNativeHash(file);

            byte[] token = "signed-license-fixture".getBytes(StandardCharsets.UTF_8);
            byte[] protectedToken = NativeLicenseVault.protect(token);
            if (Arrays.equals(token, protectedToken)) {
                throw new AssertionError("DPAPI output unexpectedly equals plaintext.");
            }
            byte[] restored = NativeLicenseVault.unprotect(protectedToken);
            if (!Arrays.equals(token, restored)) {
                throw new AssertionError("DPAPI round-trip changed the token.");
            }
            protectedToken[protectedToken.length - 1] ^= 1;
            try {
                NativeLicenseVault.unprotect(protectedToken);
                throw new AssertionError("DPAPI accepted a modified token blob.");
            } catch (java.security.GeneralSecurityException expected) {
                // Tampering must fail closed.
            }
            checkLicenseBoundaries();
            Arrays.fill(token, (byte) 0);
            Arrays.fill(restored, (byte) 0);
            Arrays.fill(protectedToken, (byte) 0);
            System.out.println("Native SHA-256 and DPAPI smoke checks passed.");
        } finally {
            Files.deleteIfExists(file);
        }
    }

    private static void checkLicenseBoundaries() throws Exception {
        rejectLicense(() -> NativeLicenseVault.protect(null));
        rejectLicense(() -> NativeLicenseVault.protect(new byte[0]));
        rejectLicense(() -> NativeLicenseVault.protect(new byte[64 * 1024 + 1]));
        rejectLicense(() -> NativeLicenseVault.unprotect(null));
        rejectLicense(() -> NativeLicenseVault.unprotect(new byte[0]));
        rejectLicense(() -> NativeLicenseVault.unprotect(new byte[64 * 1024 + 4096 + 1]));
        rejectLicense(() -> NativeLicenseVault.unprotect(new byte[64 * 1024]));

        byte[] one = new byte[] {7};
        byte[] oneProtected = NativeLicenseVault.protect(one);
        if (!Arrays.equals(one, NativeLicenseVault.unprotect(oneProtected))) {
            throw new AssertionError("One-byte DPAPI round-trip failed.");
        }

        // JNI still refuses a protected blob above 64 KiB. 60 KiB stays under that
        // input cap on current Windows DPAPI while exercising a large token.
        byte[] large = new byte[60 * 1024];
        Arrays.fill(large, (byte) 0x5a);
        byte[] largeProtected = NativeLicenseVault.protect(large);
        if (largeProtected.length == 0 || largeProtected.length > 64 * 1024) {
            throw new AssertionError("60 KiB token produced an unexpected DPAPI blob.");
        }
        if (!Arrays.equals(large, NativeLicenseVault.unprotect(largeProtected))) {
            throw new AssertionError("60 KiB DPAPI round-trip failed.");
        }

        byte[] maximum = new byte[64 * 1024];
        Arrays.fill(maximum, (byte) 0x3c);
        byte[] maximumProtected = NativeLicenseVault.protect(maximum);
        if (maximumProtected.length <= maximum.length
                || maximumProtected.length > 64 * 1024 + 4096) {
            throw new AssertionError("64 KiB token produced a DPAPI blob outside the C API limit.");
        }
        Arrays.fill(one, (byte) 0);
        Arrays.fill(oneProtected, (byte) 0);
        Arrays.fill(large, (byte) 0);
        Arrays.fill(largeProtected, (byte) 0);
        Arrays.fill(maximum, (byte) 0);
        Arrays.fill(maximumProtected, (byte) 0);
    }

    private static void rejectLicense(LicenseCall call) throws Exception {
        try {
            call.run();
        } catch (java.security.GeneralSecurityException expected) {
            return;
        }
        throw new AssertionError("License boundary was accepted.");
    }

    @FunctionalInterface
    private interface LicenseCall {
        void run() throws Exception;
    }

    private static void verifySignedArtifactWithNativeHash(Path file) throws Exception {
        byte[] bytes = Files.readAllBytes(file);
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        String manifestText = "MC-PROTECT-MANIFEST\t1\n" + hash + "\t" + file.getFileName() + "\n";
        byte[] manifest = manifestText.getBytes(StandardCharsets.UTF_8);
        KeyPairGenerator keyGenerator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair keyPair = keyGenerator.generateKeyPair();
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(keyPair.getPrivate());
        signer.update(manifest);
        byte[] signature = signer.sign();

        SignedManifestVerifier verifier = new SignedManifestVerifier();
        verifier.verifySingleArtifact(file, manifest, signature, keyPair.getPublic());
        Files.writeString(file, "tampered", StandardCharsets.US_ASCII);
        try {
            verifier.verifySingleArtifact(file, manifest, signature, keyPair.getPublic());
            throw new AssertionError("Signed manifest verification accepted a modified artifact.");
        } catch (IntegrityException expected) {
            // The signed hash must reject changed bytes.
        }
        Arrays.fill(bytes, (byte) 0);
        Arrays.fill(signature, (byte) 0);
    }
}
