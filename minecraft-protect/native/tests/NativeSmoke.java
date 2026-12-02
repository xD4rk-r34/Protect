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
            Arrays.fill(token, (byte) 0);
            Arrays.fill(restored, (byte) 0);
            Arrays.fill(protectedToken, (byte) 0);
            System.out.println("Native SHA-256 and DPAPI smoke checks passed.");
        } finally {
            Files.deleteIfExists(file);
        }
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
