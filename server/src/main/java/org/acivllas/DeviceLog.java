package org.acivllas;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/** Account to device-token history with retention. Tokens are server-side HMACs; no raw identifiers are stored. */
final class DeviceLog {
    private final Path file;
    private Properties rows = new Properties();
    DeviceLog(Path file) throws IOException {
        this.file = file;
        Files.createDirectories(file.getParent());
        if (Files.exists(file)) try (var in = Files.newInputStream(file)) { rows.load(in); }
    }
    /** How many devices per account are remembered; switching between them raises no alert. */
    static final int KNOWN = 5;
    /**
     * Records the token for the account. Returns the most recent other token when this device was never seen
     * for the account (within retention), otherwise null. Value format: "newest;older;...|day"
     * (the old single-token format "token|day" reads the same way).
     */
    String observe(UUID account, String token, long day, int retentionDays) throws IOException {
        Properties next = (Properties) rows.clone();
        next.stringPropertyNames().stream().filter(k -> expired(next.getProperty(k), day, retentionDays))
                .toList().forEach(next::remove);
        String old = next.getProperty(account.toString());
        List<String> known = new ArrayList<>();
        if (old != null && old.indexOf('|') > 0)
            for (String t : old.substring(0, old.indexOf('|')).split(";")) if (!t.isBlank()) known.add(t);
        String previous = known.isEmpty() || known.contains(token) ? null : known.get(0);
        known.remove(token);
        known.add(0, token);
        while (known.size() > KNOWN) known.remove(known.size() - 1);
        next.setProperty(account.toString(), String.join(";", known) + "|" + day);
        if (!next.equals(rows)) commit(next);
        return previous;
    }
    private static boolean expired(String value, long day, int retentionDays) {
        try { return day - Long.parseLong(value.substring(value.indexOf('|') + 1)) > retentionDays; }
        catch (RuntimeException malformed) { return true; }
    }
    private void commit(Properties next) throws IOException {
        Path temp = Files.createTempFile(file.getParent(), "dev-", ".tmp");
        try {
            try (var out = Files.newOutputStream(temp)) { next.store(out, "AcIvllas device history"); }
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            rows = next;
        } finally { Files.deleteIfExists(temp); }
    }
}
