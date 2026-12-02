package ua.mcprotect.core;

import java.io.IOException;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;

/** Runtime integrity checks that a Minecraft mod or project can call from its own startup hook. */
public final class ProjectProtection {
    private static final long MAX_MANIFEST_BYTES = 1_048_576;
    private static final long SIGNATURE_BYTES = 64;

    private final SignedManifestVerifier verifier;

    public ProjectProtection() {
        this(new SignedManifestVerifier());
    }

    ProjectProtection(SignedManifestVerifier verifier) {
        if (verifier == null) {
            throw new IllegalArgumentException("Manifest verifier must not be null.");
        }
        this.verifier = verifier;
    }

    /** Verifies one packaged project artifact using sidecars named <artifact>.manifest and <artifact>.sig. */
    public VerificationResult verifyArtifact(Path artifact, PublicKey trustedPublicKey)
            throws IOException, GeneralSecurityException, IntegrityException {
        if (artifact == null) {
            throw new IllegalArgumentException("Artifact path must not be null.");
        }
        Path absoluteArtifact = artifact.toAbsolutePath().normalize();
        Path manifest = absoluteArtifact.resolveSibling(absoluteArtifact.getFileName() + ".manifest");
        Path signature = absoluteArtifact.resolveSibling(absoluteArtifact.getFileName() + ".sig");
        return verifier.verifySingleArtifact(absoluteArtifact, readBounded(manifest, MAX_MANIFEST_BYTES),
                readBounded(signature, SIGNATURE_BYTES), trustedPublicKey);
    }

    /** Finds the JAR containing anchorClass and verifies it from inside the mod's normal startup hook. */
    public VerificationResult verifyCurrentJar(Class<?> anchorClass, PublicKey trustedPublicKey)
            throws IOException, GeneralSecurityException, IntegrityException {
        if (anchorClass == null) {
            throw new IllegalArgumentException("Anchor class must not be null.");
        }
        if (anchorClass.getProtectionDomain() == null || anchorClass.getProtectionDomain().getCodeSource() == null) {
            throw new IntegrityException("Could not locate the current mod artifact.");
        }
        URL location = anchorClass.getProtectionDomain().getCodeSource().getLocation();
        try {
            Path artifact = Path.of(location.toURI());
            return verifyArtifact(artifact, trustedPublicKey);
        } catch (URISyntaxException | IllegalArgumentException e) {
            throw new IntegrityException("Could not resolve the current mod artifact path.", e);
        }
    }

    /** Verifies every file in a standalone protected project directory. */
    public VerificationResult verifyDirectory(Path projectDirectory, Path manifestFile, Path signatureFile,
                                              PublicKey trustedPublicKey)
            throws IOException, GeneralSecurityException, IntegrityException {
        return verifier.verify(projectDirectory, readBounded(manifestFile, MAX_MANIFEST_BYTES),
                readBounded(signatureFile, SIGNATURE_BYTES), trustedPublicKey);
    }

    private static byte[] readBounded(Path file, long maximumBytes) throws IOException, IntegrityException {
        if (file == null || Files.size(file) > maximumBytes) {
            throw new IntegrityException("Protection metadata is missing or too large.");
        }
        return Files.readAllBytes(file);
    }
}
