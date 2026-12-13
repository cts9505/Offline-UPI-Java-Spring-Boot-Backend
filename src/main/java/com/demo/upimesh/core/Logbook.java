package com.demo.upimesh.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Clock;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/** Recent server events, kept across restarts. Never pass PINs, codes or keys to it. */
public final class Logbook {
    public record Entry(long at, String level, String category, String message) {}

    private static final int KEEP = 500;
    private final Deque<Entry> entries = new ArrayDeque<>();
    private final List<Consumer<Entry>> listeners = new CopyOnWriteArrayList<>();
    private final Path file;
    private final Clock clock;
    private int lines;

    Logbook(Path dir, Clock clock) {
        this.file = dir.resolve("events.log");
        this.clock = clock;
        if (!Files.exists(file)) return;
        try {
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                String[] p = line.split("\t", 4);
                if (p.length == 4 && p[0].matches("\\d{1,18}")) {
                    keep(new Entry(Long.parseLong(p[0]), p[1], p[2], p[3]));
                }
                lines++;
            }
        } catch (IOException e) {
            System.err.println("Could not read " + file + ": " + e);
        }
    }

    synchronized void add(String level, String category, String message) {
        Entry e = new Entry(clock.millis(), level, category, message.replaceAll("[\\r\\n\\t]", " "));
        keep(e);
        try {
            if (++lines > KEEP * 4) {
                Files.write(file, entries.stream().map(Logbook::line).toList());
                lines = entries.size();
            } else {
                Files.writeString(file, line(e) + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        } catch (IOException ex) {
            // Logging must never undo a completed payment.
            System.err.println("Could not write " + file + ": " + ex);
        }
        listeners.forEach(l -> l.accept(e));
    }

    private static String line(Entry e) {
        return e.at() + "\t" + e.level() + "\t" + e.category() + "\t" + e.message();
    }

    private void keep(Entry e) {
        entries.addLast(e);
        while (entries.size() > KEEP) entries.removeFirst();
    }

    public synchronized List<Entry> recent() {
        return List.copyOf(entries);
    }

    /** Returns a handle that stops the subscription. Listeners must not block. */
    public Runnable subscribe(Consumer<Entry> listener) {
        listeners.add(listener);
        return () -> listeners.remove(listener);
    }
}
