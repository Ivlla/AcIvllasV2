package org.acivllas;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.HexFormat;
import java.util.regex.*;

/** Identifies the submitted standalone loader by its bytes. No sample classes are loaded. */
final class KnownLoader {
    private static final int SIZE = 3061232;
    private static final String HASH = "b7face8f799b9b8c97a5a3367447fa8ecc9d6e36fdfb917826846d44bbc78b31";
    // Accept direct executable-JAR launches. Stop at a main class, another mode, or ambiguous options.
    private static final Pattern TOKEN = Pattern.compile("\\s*(?:\"([^\"]*)\"|([^\\s\"]+))(?=\\s|$)");
    private static volatile boolean found;
    private static boolean started;

    static synchronized void start() {
        if (started || !System.getProperty("os.name", "").startsWith("Windows")) return;
        started = true;
        Thread monitor = new Thread(KnownLoader::monitor, "AcIvllas-loader-watch");
        monitor.setDaemon(true);
        monitor.start();
    }

    static boolean seen() { return found; }

    static String jarArgument(String line) {
        Matcher tokens = TOKEN.matcher(line);
        int end = 0;
        boolean executable = true, expectJar = false;
        while (tokens.find() && tokens.start() == end) {
            end = tokens.end();
            String value = tokens.group(1) != null ? tokens.group(1) : tokens.group(2);
            if (executable) {
                String name = value.substring(Math.max(value.lastIndexOf('/'), value.lastIndexOf('\\')) + 1);
                if (!name.equalsIgnoreCase("javaw.exe") && !name.equalsIgnoreCase("java.exe")) return null;
                executable = false;
            } else if (expectJar) {
                // A drive-qualified path avoids resolving a different process's working directory.
                return value.matches("(?i)[a-z]:[\\\\/].*") ? value : null;
            } else if (value.equals("-jar")) {
                expectJar = true;
            } else if (!(value.startsWith("-D") || value.startsWith("-X") || value.equals("-ea"))) {
                return null;
            }
        }
        return null;
    }

    static boolean matches(Path path) {
        try {
            if (!Files.isRegularFile(path) || Files.size(path) != SIZE) return false;
            try (InputStream input = Files.newInputStream(path)) {
                byte[] bytes = input.readNBytes(SIZE + 1);
                return bytes.length == SIZE && HASH.equals(HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(bytes)));
            }
        } catch (IOException | GeneralSecurityException | RuntimeException unavailable) {
            return false;
        }
    }

    private static void monitor() {
        long self = ProcessHandle.current().pid();
        String script = """
                $ErrorActionPreference='Stop'
                [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
                $game=[Diagnostics.Process]::GetProcessById(%d)
                while (!$game.HasExited) {
                    Get-CimInstance Win32_Process -Filter "Name='java.exe' OR Name='javaw.exe'" |
                        Where-Object { $_.ProcessId -ne %d -and $_.CommandLine } |
                        ForEach-Object {
                            [Console]::WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.CommandLine)))
                        }
                    Start-Sleep -Seconds 2
                }
                """.formatted(self, self);
        Process child = null;
        while (!found) {
            try {
                Path shell = Path.of(System.getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
                child = new ProcessBuilder(shell.toString(), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
                        .redirectError(ProcessBuilder.Redirect.DISCARD).start();
                try (BufferedReader lines = child.inputReader(StandardCharsets.UTF_8)) {
                    String line;
                    while (!found && (line = lines.readLine()) != null) {
                        String cmd = new String(java.util.Base64.getDecoder().decode(line), StandardCharsets.UTF_8);
                        String jar = jarArgument(cmd);
                        if (jar != null) {
                            try { found = matches(Path.of(jar)); }
                            catch (InvalidPathException invalid) { /* skip malformed arguments */ }
                        }
                    }
                }
            } catch (IOException | RuntimeException unavailable) {
                // Existing client checks continue while the monitor is unavailable.
            } finally {
                if (child != null) child.destroyForcibly();
            }
            if (!found) {
                try { Thread.sleep(30000); }
                catch (InterruptedException stopped) { Thread.currentThread().interrupt(); return; }
            }
        }
    }
}
