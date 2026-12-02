package ua.mcprotect.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Verifies a signed release manifest and every file in a protected payload directory. */
public final class SignedManifestVerifier {
    private static final String HEADER = "MC-PROTECT-MANIFEST\t1";
    private static final int MAX_MANIFEST_BYTES = 1_048_576;
    private static final int MAX_ENTRIES = 10_000;
    private static final Pattern SHA256 = Pattern.compile("[0-9a-fA-F]{64}");

    public VerificationResult verify(
            Path payloadRoot,
            byte[] manifestBytes,
            byte[] signatureBytes,
            PublicKey trustedPublicKey
    ) throws IOException, GeneralSecurityException, IntegrityException {
        if (payloadRoot == null || manifestBytes == null || signatureBytes == null || trustedPublicKey == null) {
            throw new IllegalArgumentException("Verification inputs must not be null.");
        }
        if (manifestBytes.length == 0 || manifestBytes.length > MAX_MANIFEST_BYTES) {
            throw new IntegrityException("Manifest size is invalid.");
        }
        if (signatureBytes.length != 64) {
            throw new IntegrityException("Ed25519 signature must be exactly 64 bytes.");
        }

        verifyManifestSignature(manifestBytes, signatureBytes, trustedPublicKey);

        List<ManifestEntry> entries = parseManifest(manifestBytes);
        Path root = payloadRoot.toRealPath();
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            throw new IntegrityException("Payload root is not a directory.");
        }

        List<Path> verifiedFiles = new ArrayList<>(entries.size());
        Set<String> listedPaths = new HashSet<>();
        for (ManifestEntry entry : entries) {
            Path file = resolveSafeFile(root, entry.path());
            if (!NativeIntegrity.verifySha256(file, entry.sha256())) {
                throw new IntegrityException("File hash does not match the signed manifest: " + entry.path());
            }
            listedPaths.add(entry.path().toLowerCase(Locale.ROOT));
            verifiedFiles.add(file);
        }

        rejectUnlistedFiles(root, listedPaths);
        return new VerificationResult(verifiedFiles);
    }

    public VerificationResult verifySingleArtifact(
            Path artifact,
            byte[] manifestBytes,
            byte[] signatureBytes,
            PublicKey trustedPublicKey
    ) throws IOException, GeneralSecurityException, IntegrityException {
        if (artifact == null || manifestBytes == null || signatureBytes == null || trustedPublicKey == null) {
            throw new IllegalArgumentException("Verification inputs must not be null.");
        }
        if (manifestBytes.length == 0 || manifestBytes.length > MAX_MANIFEST_BYTES || signatureBytes.length != 64) {
            throw new IntegrityException("Manifest or signature size is invalid.");
        }
        verifyManifestSignature(manifestBytes, signatureBytes, trustedPublicKey);

        List<ManifestEntry> entries = parseManifest(manifestBytes);
        if (entries.size() != 1) {
            throw new IntegrityException("Single-artifact verification requires exactly one manifest entry.");
        }
        Path absoluteArtifact = artifact.toAbsolutePath().normalize();
        Path parent = absoluteArtifact.getParent();
        if (parent == null) {
            throw new IntegrityException("Artifact has no parent directory.");
        }
        Path root = parent.toRealPath();
        String expectedName = absoluteArtifact.getFileName().toString();
        ManifestEntry entry = entries.get(0);
        if (!entry.path().equals(expectedName)) {
            throw new IntegrityException("Manifest does not describe the expected artifact.");
        }
        Path realFile = resolveSafeFile(root, entry.path());
        if (!NativeIntegrity.verifySha256(realFile, entry.sha256())) {
            throw new IntegrityException("Artifact hash does not match the signed manifest.");
        }
        return new VerificationResult(List.of(realFile));
    }

    private static void verifyManifestSignature(byte[] manifestBytes, byte[] signatureBytes, PublicKey trustedPublicKey)
            throws GeneralSecurityException, IntegrityException {
        if (manifestBytes.length == 0 || manifestBytes.length > MAX_MANIFEST_BYTES) {
            throw new IntegrityException("Manifest size is invalid.");
        }
        if (signatureBytes.length != 64) {
            throw new IntegrityException("Ed25519 signature must be exactly 64 bytes.");
        }
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(trustedPublicKey);
        verifier.update(manifestBytes);
        if (!verifier.verify(signatureBytes)) {
            throw new IntegrityException("Manifest signature is invalid.");
        }
    }

    private static List<ManifestEntry> parseManifest(byte[] bytes) throws IntegrityException {
        final String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IntegrityException("Manifest is not valid UTF-8.", e);
        }
        if (text.indexOf('\r') >= 0 || !text.endsWith("\n")) {
            throw new IntegrityException("Manifest must use LF line endings and end with a newline.");
        }

        String[] lines = text.split("\n", -1);
        if (lines.length < 3 || !HEADER.equals(lines[0]) || !lines[lines.length - 1].isEmpty()) {
            throw new IntegrityException("Manifest header or layout is invalid.");
        }
        if (lines.length - 2 > MAX_ENTRIES) {
            throw new IntegrityException("Manifest contains too many entries.");
        }

        List<ManifestEntry> entries = new ArrayList<>();
        Set<String> uniquePaths = new HashSet<>();
        for (int i = 1; i < lines.length - 1; i++) {
            String line = lines[i];
            int tab = line.indexOf('\t');
            if (tab <= 0 || tab != line.lastIndexOf('\t')) {
                throw new IntegrityException("Manifest entry " + (i + 1) + " must have two tab-separated fields.");
            }
            String hash = line.substring(0, tab);
            String relativePath = line.substring(tab + 1);
            if (!SHA256.matcher(hash).matches()) {
                throw new IntegrityException("Manifest entry " + (i + 1) + " has an invalid SHA-256 hash.");
            }
            validateRelativePath(relativePath, i + 1);
            String collisionKey = relativePath.toLowerCase(Locale.ROOT);
            if (!uniquePaths.add(collisionKey)) {
                throw new IntegrityException("Manifest contains a duplicate path: " + relativePath);
            }
            entries.add(new ManifestEntry(hash.toLowerCase(Locale.ROOT), relativePath));
        }
        if (entries.isEmpty()) {
            throw new IntegrityException("Manifest has no protected files.");
        }
        return entries;
    }

    private static void validateRelativePath(String relativePath, int lineNumber) throws IntegrityException {
        if (relativePath.isBlank() || relativePath.startsWith("/") || relativePath.indexOf('\\') >= 0
                || relativePath.indexOf(':') >= 0 || relativePath.indexOf('\0') >= 0) {
            throw new IntegrityException("Manifest entry " + (lineNumber + 1) + " has an unsafe path.");
        }
        for (String component : relativePath.split("/", -1)) {
            if (component.isEmpty() || component.equals(".") || component.equals("..")
                    || component.endsWith(".") || component.endsWith(" ")) {
                throw new IntegrityException("Manifest entry " + (lineNumber + 1) + " has an unsafe path.");
            }
            for (int i = 0; i < component.length(); i++) {
                char ch = component.charAt(i);
                if (ch < 0x20 || "<>\"|?*".indexOf(ch) >= 0) {
                    throw new IntegrityException("Manifest entry " + (lineNumber + 1) + " has an unsafe path.");
                }
            }
        }
    }

    private static Path resolveSafeFile(Path root, String relativePath) throws IOException, IntegrityException {
        Path current = root;
        for (String component : relativePath.split("/")) {
            current = current.resolve(component);
            if (Files.isSymbolicLink(current)) {
                throw new IntegrityException("Symbolic links are not allowed in the protected payload: " + relativePath);
            }
        }
        Path realFile = current.toRealPath();
        if (!realFile.startsWith(root) || !Files.isRegularFile(realFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new IntegrityException("Manifest path is missing or is not a regular file: " + relativePath);
        }
        return realFile;
    }

    private static void rejectUnlistedFiles(Path root, Set<String> listedPaths) throws IOException, IntegrityException {
        try {
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                    if (Files.isSymbolicLink(file) || !attributes.isRegularFile()) {
                        throw new PayloadIntegrityIOException(
                                "Protected payload contains a non-regular file: " + root.relativize(file));
                    }
                    String relative = root.relativize(file).toString().replace('\\', '/');
                    if (!listedPaths.contains(relative.toLowerCase(Locale.ROOT))) {
                        throw new PayloadIntegrityIOException("Protected payload contains an unlisted file: " + relative);
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException error) throws IOException {
                    throw error;
                }
            });
        } catch (PayloadIntegrityIOException e) {
            throw new IntegrityException(e.getMessage(), e);
        }
    }

    private static final class ManifestEntry {
        private final String sha256;
        private final String path;

        private ManifestEntry(String sha256, String path) {
            this.sha256 = sha256;
            this.path = path;
        }

        private String sha256() {
            return sha256;
        }

        private String path() {
            return path;
        }
    }

    private static final class PayloadIntegrityIOException extends IOException {
        private PayloadIntegrityIOException(String message) {
            super(message);
        }
    }
}
