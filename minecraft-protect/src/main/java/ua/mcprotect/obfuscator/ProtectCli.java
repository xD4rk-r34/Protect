package ua.mcprotect.obfuscator;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

public final class ProtectCli {
    private ProtectCli() {
    }

    public static void main(String[] args) {
        try {
            Map<String, String> options = parse(args);
            if (options.containsKey("--help")) {
                printHelp();
                return;
            }
            Path input = requiredPath(options, "--input");
            Path output = requiredPath(options, "--output");
            Path mapping = requiredPath(options, "--map");
            Path keepFile = options.containsKey("--keep-file") ? Path.of(options.get("--keep-file")) : null;

            MinecraftObfuscator.Result result = new MinecraftObfuscator().protect(input, output, mapping, keepFile);
            System.out.println("Protect complete: " + result.classes() + " classes processed.");
            System.out.println("Renamed " + result.renamedClasses() + " package-private classes, "
                    + result.renamedMethods() + " private methods, and " + result.renamedFields() + " private fields.");
            System.out.println("Encrypted " + result.encryptedStrings() + " strings in bytecode and static constants.");
            System.out.println("Verified " + result.preservedResources()
                    + " copied resource entries keep their original paths and bytes.");
            System.out.println("Verified " + result.verifiedClasses()
                    + " output classes parse and pass ASM basic bytecode checks.");
            if (result.skippedLargeStrings() > 0) {
                System.out.println("Skipped " + result.skippedLargeStrings()
                        + " oversized code string literals to preserve class-file limits.");
            }
            if (result.nestedJars() > 0) {
                System.out.println("Notice: " + result.nestedJars()
                        + " nested JAR(s) were copied as resources and were not obfuscated.");
            }
            System.out.println("Metadata classes kept: " + result.metadataKeptClasses() + ".");
            System.out.println("Protected JAR: " + output.toAbsolutePath().normalize());
            System.out.println("Private mapping: " + mapping.toAbsolutePath().normalize());
            System.out.println("Sign the protected JAR after this step.");
        } catch (Exception e) {
            System.err.println("Protect failed: " + e.getMessage());
            System.exit(2);
        }
    }

    private static Map<String, String> parse(String[] args) {
        Map<String, String> options = new LinkedHashMap<>();
        for (int i = 0; i < args.length; i++) {
            String option = args[i];
            if (option.equals("--help")) {
                options.put(option, "");
                continue;
            }
            if (!option.startsWith("--") || i + 1 >= args.length) {
                throw new IllegalArgumentException("Invalid option or missing value: " + option);
            }
            if (!option.equals("--input") && !option.equals("--output") && !option.equals("--map")
                    && !option.equals("--keep-file")) {
                throw new IllegalArgumentException("Unknown option: " + option);
            }
            if (options.putIfAbsent(option, args[++i]) != null) {
                throw new IllegalArgumentException("Duplicate option: " + option);
            }
        }
        return options;
    }

    private static Path requiredPath(Map<String, String> options, String name) {
        String value = options.get(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Missing required option " + name + ".");
        }
        return Path.of(value);
    }

    private static void printHelp() {
        System.out.println("Minecraft Protect custom obfuscator");
        System.out.println("Usage: gradle runCli --args=\"--input mod.jar --output protected.jar --map private.map [--keep-file keep.txt]\"");
    }
}
