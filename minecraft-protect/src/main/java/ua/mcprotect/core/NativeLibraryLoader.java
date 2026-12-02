package ua.mcprotect.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Loads optional native helpers only from an explicit, absolute directory. */
final class NativeLibraryLoader {
    private static final Set<String> LOADED = new HashSet<>();
    private static final String DIRECTORY_PROPERTY = "mcprotect.native.dir";

    private NativeLibraryLoader() {
    }

    static synchronized boolean loadOptional(String libraryBaseName) {
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows")) {
            return false;
        }
        if (LOADED.contains(libraryBaseName)) {
            return true;
        }
        String directory = System.getProperty(DIRECTORY_PROPERTY);
        if (directory == null || directory.isBlank()) {
            return false;
        }

        Path candidate = Path.of(directory).toAbsolutePath().normalize().resolve(libraryBaseName + ".dll");
        if (Files.isSymbolicLink(candidate) || !Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalStateException("Configured native library is missing or is not a regular file: " + candidate);
        }
        try {
            Path trustedPath = candidate.toRealPath(LinkOption.NOFOLLOW_LINKS);
            System.load(trustedPath.toString());
            LOADED.add(libraryBaseName);
            return true;
        } catch (IOException | UnsatisfiedLinkError error) {
            throw new IllegalStateException("Could not load configured native library: " + candidate, error);
        }
    }
}
