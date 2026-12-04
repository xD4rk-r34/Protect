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
            checkIntegrityFailures(file, first);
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

    private static void checkIntegrityFailures(Path changedFile, String originalHash) throws Exception {
        if (NativeIntegrity.verifySha256(changedFile, originalHash)) {
            throw new AssertionError("A mismatched digest was returned as a match.");
        }
        Path directory = Files.createTempDirectory("minecraft-protect-native-dir-");
        try {
            expectIntegrityIo(() -> NativeIntegrity.sha256(directory), "directory");
            try {
                boolean matched = NativeIntegrity.verifySha256(directory, originalHash);
                throw new AssertionError("Directory verification returned " + matched + " instead of failing.");
            } catch (java.io.IOException expected) {
                requireIoMessage(expected, "directory");
            }
            expectIntegrityIo(() -> NativeIntegrity.sha256(directory.resolve("missing-native-file.bin")), "open");
            StringBuilder longPath = new StringBuilder("C:");
            while (longPath.length() < 33000) {
                longPath.append("\\aa");
            }
            expectIntegrityIo(() -> NativeIntegrity.sha256(Path.of(longPath.toString())), "invalid path");
        } finally {
            Files.deleteIfExists(directory);
        }
    }

    private static void expectIntegrityIo(HashCall call, String messagePart) throws Exception {
        try {
            String hash = call.run();
            throw new AssertionError("Integrity call returned a digest after an error: " + hash);
        } catch (java.io.IOException expected) {
            requireIoMessage(expected, messagePart);
        }
    }

    private static void requireIoMessage(java.io.IOException error, String messagePart) {
        String message = error.getMessage() == null ? "" : error.getMessage().toLowerCase();
        if (!message.contains(messagePart)) {
            throw new AssertionError("Expected IOException containing \"" + messagePart + "\" but was: "
                    + error.getMessage());
        }
    }

    @FunctionalInterface
    private interface HashCall {
        String run() throws Exception;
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

        byte[] maximum = new byte[64 * 1024];
        Arrays.fill(maximum, (byte) 0x3c);
        byte[] maximumProtected = NativeLicenseVault.protect(maximum);
        if (maximumProtected.length <= maximum.length
                || maximumProtected.length > 64 * 1024 + 4096) {
            throw new AssertionError("64 KiB token produced a DPAPI blob outside the C API limit.");
        }
        if (!Arrays.equals(maximum, NativeLicenseVault.unprotect(maximumProtected))) {
            throw new AssertionError("64 KiB DPAPI round-trip failed.");
        }
        try {
            NativeLicenseVault.unprotect(new byte[64 * 1024 + 1]);
        } catch (java.security.GeneralSecurityException expected) {
            if (expected.getMessage() == null || !expected.getMessage().contains("unlock")) {
                throw new AssertionError("Blob above 64 KiB did not reach DPAPI: " + expected.getMessage());
            }
            Arrays.fill(one, (byte) 0);
            Arrays.fill(oneProtected, (byte) 0);
            Arrays.fill(maximum, (byte) 0);
            Arrays.fill(maximumProtected, (byte) 0);
            return;
        }
        throw new AssertionError("Garbage protected blob above 64 KiB was accepted.");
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
