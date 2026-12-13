package com.demo.upimesh.core;

import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.util.*;
import java.util.function.Function;

/**
 * Durable state in one file. Each change is applied to a copy, written to disk,
 * and only then made visible, so a failed write changes nothing.
 * Suitable for a single server process with a small amount of demo data.
 */
final class Store {
    static final class Account implements Serializable {
        private static final long serialVersionUID = 1L;
        String vpa, enrolmentCode, deviceId;
        byte[] devicePublicKey, pinSalt, pinHash;
        long balancePaise;
        long registeredAt;
        String name, bank, accountNumber, ifsc;
        int failedPins;
    }

    /** An authenticated request waiting for the operator. The PIN stays encrypted. */
    static final class Pending implements Serializable {
        private static final long serialVersionUID = 1L;
        byte[] wire;
        String bridge;
        int hops;
        long receivedAt;
    }

    /** One settled or rejected payment, for the operator console. */
    record Txn(long at, String packetId, String packetHash, String sender, String receiver, String amount,
               String outcome, String reason, String transactionId, String bridge, int hops)
            implements Serializable {}

    static final class State implements Serializable {
        private static final long serialVersionUID = 1L;
        final Map<String, Account> accounts = new LinkedHashMap<>();
        final Map<String, Receipt> receipts = new HashMap<>();
        final Set<String> nonces = new HashSet<>();
        final Map<String, Pending> pending = new LinkedHashMap<>();
        final List<Txn> transactions = new ArrayList<>();
        long nextTransactionId = 1;
    }

    private final Path file;
    private State state;

    Store(Path dir, Function<State, Boolean> seed) {
        this.file = dir.resolve("state.bin");
        if (Files.exists(file)) {
            try (ObjectInputStream in = new ObjectInputStream(Files.newInputStream(file))) {
                state = (State) in.readObject();
            } catch (IOException | ClassNotFoundException e) {
                // Never start with empty state over an unreadable file.
                throw new IllegalStateException("Cannot read " + file, e);
            }
        } else {
            state = new State();
            seed.apply(state);
            save(serialize(state));
        }
    }

    synchronized <T> T read(Function<State, T> work) {
        return work.apply(state);
    }

    /** Runs work on a throwaway copy, to see a result without applying it. */
    synchronized <T> T preview(Function<State, T> work) {
        return work.apply(deserialize(serialize(state)));
    }

    synchronized <T> T update(Function<State, T> work) {
        byte[] before = serialize(state);
        State copy = deserialize(before);
        T result = work.apply(copy);
        byte[] after = serialize(copy);
        save(after);
        state = copy;
        return result;
    }

    private void save(byte[] bytes) {
        try {
            Path temp = file.resolveSibling("state.tmp");
            Files.write(temp, bytes);
            try (FileChannel c = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                c.force(true);
            }
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] serialize(State s) {
        try (ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
                out.writeObject(s);
            }
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static State deserialize(byte[] bytes) {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
            return (State) in.readObject();
        } catch (IOException | ClassNotFoundException e) {
            throw new IllegalStateException(e);
        }
    }
}
