package ua.mcprotect.core;

import java.nio.file.Path;
import java.util.List;

public final class VerificationResult {
    private final List<Path> verifiedFiles;

    VerificationResult(List<Path> verifiedFiles) {
        this.verifiedFiles = List.copyOf(verifiedFiles);
    }

    public List<Path> verifiedFiles() {
        return verifiedFiles;
    }
}
