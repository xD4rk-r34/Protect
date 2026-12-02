package ua.mcprotect.tools;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Creates a complete deterministic manifest and detached Ed25519 signature for a release payload. */
public final class ManifestSigner {
    private static final String HEADER = "MC-PROTECT-MANIFEST\t1";
    private static final int MAX_MANIFEST_BYTES = 1_048_576;
    private static final int MAX_ENTRIES = 10_000;
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    private ManifestSigner() {
    }

    public static void main(String[] args) {
        try {
            if (args.length != 4) {
                throw new IllegalArgumentException(
                        "Usage: ManifestSigner <payload-dir> <private-key.p8> <manifest-out> <signature-out>");
            }
            sign(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]), Path.of(args[3]));
            System.out.println("Signed manifest created.");
        } catch (Exception e) {
            System.err.println("ERROR: " + e.getMessage());
            System.exit(2);
        }
    }

    private static void sign(Path payloadArgument, Path privateKeyArgument, Path manifestArgument,
                             Path signatureArgument) throws IOException, GeneralSecurityException {
        Path root = payloadArgument.toRealPath();
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Payload path is not a directory.");
        }

        Path privateKeyPath = privateKeyArgument.toRealPath();
        if (Files.isSymbolicLink(privateKeyArgument.toAbsolutePath().normalize()) || privateKeyPath.startsWith(root)) {
            throw new IOException("Private key must be a regular file outside the payload directory.");
        }
        requireOutputOutsidePayload(root, manifestArgument);
        requireOutputOutsidePayload(root, signatureArgument);

        Path manifestOutput = canonicalOutputPath(manifestArgument);
        Path signatureOutput = canonicalOutputPath(signatureArgument);
        if (manifestOutput.equals(signatureOutput)) {
            throw new IOException("Manifest and signature output paths must be different.");
        }
        if (Files.exists(manifestOutput) || Files.exists(signatureOutput)) {
            throw new IOException("Refusing to overwrite an existing manifest or signature.");
        }

        List<Entry> entries = collectEntries(root);
        byte[] manifestBytes = formatManifest(entries);
        PrivateKey privateKey = KeyFactory.getInstance("Ed25519")
                .generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(privateKeyPath)));
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(privateKey);
        signer.update(manifestBytes);
        byte[] signatureBytes = signer.sign();

        Files.write(manifestOutput, manifestBytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        try {
            Files.write(signatureOutput, signatureBytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (IOException e) {
            Files.deleteIfExists(manifestOutput);
            throw e;
        }
    }

    private static void requireOutputOutsidePayload(Path root, Path outputArgument) throws IOException {
        Path output = canonicalOutputPath(outputArgument);
        if (output.startsWith(root)) {
            throw new IOException("Manifest and signature must be stored outside the payload directory.");
        }
    }

    private static Path canonicalOutputPath(Path argument) throws IOException {
        Path absolute = argument.toAbsolutePath().normalize();
        Path parent = absolute.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw new IOException("Output parent directory must already exist: " + parent);
        }
        return parent.toRealPath().resolve(absolute.getFileName()).normalize();
    }

    private static List<Entry> collectEntries(Path root) throws IOException {
        List<Entry> entries = new ArrayList<>();
        Set<String> uniquePaths = new HashSet<>();
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                if (Files.isSymbolicLink(file) || !attributes.isRegularFile()) {
                    throw new IOException("Payload contains a symlink or non-regular file: " + root.relativize(file));
                }
                String relative = root.relativize(file).toString().replace('\\', '/');
                validateRelativePath(relative);
                if (!uniquePaths.add(relative.toLowerCase(Locale.ROOT))) {
                    throw new IOException("Payload has paths that collide on common filesystems: " + relative);
                }
                if (entries.size() >= MAX_ENTRIES) {
                    throw new IOException("Payload contains too many files.");
                }
                try {
                    entries.add(new Entry(sha256(file), relative));
                } catch (GeneralSecurityException e) {
                    throw new IOException("This Java runtime does not provide SHA-256.", e);
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException error) throws IOException {
                throw error;
            }
        });
        entries.sort(Comparator.comparing(Entry::path));
        return entries;
    }

    private static void validateRelativePath(String path) throws IOException {
        if (path.isBlank() || path.startsWith("/") || path.indexOf('\\') >= 0
                || path.indexOf(':') >= 0 || path.indexOf('\0') >= 0) {
            throw new IOException("Payload contains an unsafe path: " + path);
        }
        for (String component : path.split("/", -1)) {
            if (component.isEmpty() || component.equals(".") || component.equals("..")
                    || component.endsWith(".") || component.endsWith(" ")) {
                throw new IOException("Payload contains an unsafe path: " + path);
            }
            for (int i = 0; i < component.length(); i++) {
                char ch = component.charAt(i);
                if (ch < 0x20 || "<>\"|?*".indexOf(ch) >= 0) {
                    throw new IOException("Payload contains an unsafe path: " + path);
                }
            }
        }
    }

    private static byte[] formatManifest(List<Entry> entries) throws IOException {
        if (entries.isEmpty()) {
            throw new IOException("Payload is empty.");
        }
        StringBuilder text = new StringBuilder(HEADER).append('\n');
        for (Entry entry : entries) {
            if (!SHA256.matcher(entry.sha256()).matches()) {
                throw new IOException("Internal error: invalid SHA-256 value.");
            }
            text.append(entry.sha256()).append('\t').append(entry.path()).append('\n');
        }
        byte[] bytes = text.toString().getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_MANIFEST_BYTES) {
            throw new IOException("Generated manifest is too large.");
        }
        return bytes;
    }

    private static String sha256(Path file) throws IOException, GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = Files.newInputStream(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[64 * 1024];
            int count;
            while ((count = input.read(buffer)) != -1) {
                digest.update(buffer, 0, count);
            }
        }
        byte[] hash = digest.digest();
        char[] alphabet = "0123456789abcdef".toCharArray();
        char[] encoded = new char[hash.length * 2];
        for (int i = 0; i < hash.length; i++) {
            int value = hash[i] & 0xff;
            encoded[i * 2] = alphabet[value >>> 4];
            encoded[i * 2 + 1] = alphabet[value & 0x0f];
        }
        return new String(encoded);
    }

    private static final class Entry {
        private final String sha256;
        private final String path;

        private Entry(String sha256, String path) {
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
}
