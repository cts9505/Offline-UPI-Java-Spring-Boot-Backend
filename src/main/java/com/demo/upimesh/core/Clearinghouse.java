package com.demo.upimesh.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Pattern;

/** Devices, balances and settlement rules. Independent of any web framework. */
public final class Clearinghouse {
    private static final long MAX_AGE_MS = 24L * 60 * 60 * 1000;
    private static final long MAX_SKEW_MS = 5L * 60 * 1000;
    private static final int MAX_PACKET_BYTES = 8192;
    private static final int MAX_PIN_FAILURES = 5;
    private static final Pattern AMOUNT = Pattern.compile("\\d{1,7}(\\.\\d{1,2})?");
    private static final Pattern PIN = Pattern.compile("\\d{4,6}");
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9-]{8,64}");
    private static final DateTimeFormatter DAY =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

    public record AccountView(String vpa, String name, String bank, String accountNumber, String ifsc, String balance, boolean registered, boolean locked,
                              String deviceId, String enrolmentCode) {}
    public record PendingView(String packetHash, long receivedAt, String bridge, int hops, String senderVpa,
                              String receiverVpa, String amount, String check) {}

    private final Clock clock;
    private final Store store;
    private final Logbook log;
    private final KeyPair encryptionKeys, receiptKeys;
    private volatile boolean reviewMode;

    public Clearinghouse(Path dataDir, Clock clock, boolean reviewMode) {
        this.clock = clock;
        this.reviewMode = reviewMode;
        try {
            Files.createDirectories(dataDir);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        this.log = new Logbook(dataDir, clock);
        this.encryptionKeys = Crypto.loadOrCreate(dataDir, "encryption");
        this.receiptKeys = Crypto.loadOrCreate(dataDir, "receipt");
        this.store = new Store(dataDir, state -> {
            for (String name : List.of("alice", "bob", "carol")) {
                Store.Account a = new Store.Account();
                a.vpa = name + "@demo";
                a.enrolmentCode = Crypto.randomCode();
                a.balancePaise = 500_000;
                state.accounts.put(a.vpa, a);
            }
            return true;
        });
        // Demo bank details, also added to data saved by an earlier version.
        store.update(state -> {
            for (Store.Account a : state.accounts.values()) {
                if (a.bank != null) continue;
                String n = a.vpa.substring(0, a.vpa.indexOf('@'));
                bankDetails(a, Character.toUpperCase(n.charAt(0)) + n.substring(1) + " (Demo)", "Demo National Bank");
            }
            return true;
        });
    }

    private static void bankDetails(Store.Account a, String name, String bank) {
        a.name = name;
        a.bank = bank;
        a.accountNumber = "DEMO" + String.format("%08d", new java.security.SecureRandom().nextInt(100_000_000));
        a.ifsc = "DEMO0000001";
    }

    public Map<String, Object> addUser(String vpa, String name, String bank, String balance) {
        String text = "[A-Za-z0-9 .&()-]{2,40}";
        if (vpa == null || !vpa.matches("[A-Za-z0-9._-]{2,30}@[A-Za-z0-9.-]{2,30}") || name == null || !name.matches(text)
                || bank == null || !bank.matches(text) || balance == null || !AMOUNT.matcher(balance).matches()) {
            throw invalid();
        }
        String code = store.update(state -> {
            if (state.accounts.containsKey(vpa)) throw new ApiException(409, "USER_EXISTS", "That VPA already exists");
            if (state.accounts.size() >= 50) throw new ApiException(409, "USER_LIMIT", "At most 50 demo users");
            Store.Account a = new Store.Account();
            a.vpa = vpa;
            bankDetails(a, name, bank);
            a.balancePaise = new BigDecimal(balance).movePointRight(2).longValueExact();
            a.enrolmentCode = Crypto.randomCode();
            state.accounts.put(vpa, a);
            return a.enrolmentCode;
        });
        log.add("INFO", "OPERATOR", "User added: " + vpa);
        return map("vpa", vpa, "enrolmentCode", code);
    }

    public Map<String, Object> removeUser(String vpa) {
        store.update(state -> {
            Store.Account a = state.accounts.get(vpa);
            if (a == null) throw new ApiException(404, "NO_SUCH_ACCOUNT", "No such account");
            if (a.deviceId != null) unlink(state, a); // also rejects its queued payments
            state.accounts.remove(vpa);
            return true;
        });
        log.add("WARN", "OPERATOR", "User removed: " + vpa);
        return map("vpa", vpa, "removed", true);
    }

    public Logbook log() { return log; }
    public boolean reviewMode() { return reviewMode; }

    public void setReviewMode(boolean on) {
        reviewMode = on;
        log.add("WARN", "OPERATOR", "Review mode " + (on ? "on" : "off"));
    }

    public Map<String, Object> publicKeys() {
        Base64.Encoder b = Base64.getEncoder();
        String enc = b.encodeToString(encryptionKeys.getPublic().getEncoded());
        String rec = b.encodeToString(receiptKeys.getPublic().getEncoded());
        return map("encryptionPublicKey", enc, "receiptPublicKey", rec, "keyVersion", "v1",
                "encryptionKey", enc, "receiptKey", rec);
    }

    public Map<String, Object> health() {
        return map("status", "UP", "reviewMode", reviewMode,
                "accounts", store.read(s -> s.accounts.size()),
                "encryptionKeyFingerprint", Crypto.sha256Hex(encryptionKeys.getPublic().getEncoded()),
                "receiptKeyFingerprint", Crypto.sha256Hex(receiptKeys.getPublic().getEncoded()));
    }

    // ---------------------------------------------------------------- devices

    public Map<String, Object> register(String vpa, String code, String pin, String deviceId, String key) {
        if (vpa == null || code == null || pin == null || deviceId == null || key == null
                || !PIN.matcher(pin).matches() || !ID.matcher(deviceId).matches()) {
            throw invalid();
        }
        byte[] publicKey;
        try {
            publicKey = Base64.getDecoder().decode(key);
            Crypto.ecPublicKey(publicKey);
        } catch (IllegalArgumentException | GeneralSecurityException | ClassCastException e) {
            throw new ApiException(400, "INVALID_PUBLIC_KEY", "A P-256 public key is required");
        }
        // A wrong PIN must be saved, so errors are returned from the update and thrown outside it.
        Object result = store.update(state -> {
            Store.Account a = state.accounts.get(vpa);
            if (a == null) return badCode();
            if (a.deviceId == null) {
                if (!a.enrolmentCode.equals(code)) return badCode();
                if (state.accounts.values().stream().anyMatch(o -> deviceId.equals(o.deviceId))) {
                    return new ApiException(409, "DEVICE_ALREADY_REGISTERED", "Device is linked to another account");
                }
                a.deviceId = deviceId;
                a.devicePublicKey = publicKey;
                a.pinSalt = Crypto.salt();
                a.pinHash = Crypto.pinHash(pin, a.pinSalt);
                a.registeredAt = clock.millis();
                return a.registeredAt;
            }
            // The same phone may repeat a request whose response was lost.
            if (!a.enrolmentCode.equals(code) || !a.deviceId.equals(deviceId)
                    || !Arrays.equals(a.devicePublicKey, publicKey)) {
                return new ApiException(409, "ENROLMENT_CODE_USED", "Enrolment code is already used");
            }
            ApiException pinError = checkPin(a, pin);
            return pinError != null ? pinError : a.registeredAt;
        });
        if (result instanceof ApiException e) throw refused("DEVICE", "Registration refused for " + safe(vpa), e);
        log.add("INFO", "DEVICE", "Device registered for " + vpa);
        Map<String, Object> keys = publicKeys();
        return map("deviceId", deviceId, "vpa", vpa, "registeredAt", result,
                "encryptionPublicKey", keys.get("encryptionPublicKey"),
                "receiptPublicKey", keys.get("receiptPublicKey"));
    }

    public Map<String, Object> deregister(String vpa, String deviceId, String pin) {
        if (vpa == null || deviceId == null || pin == null) throw invalid();
        Object result = store.update(state -> {
            Store.Account a = state.accounts.get(vpa);
            if (a == null || !deviceId.equals(a.deviceId)) {
                return new ApiException(403, "DEREGISTER_REFUSED", "Device is not linked to this account");
            }
            ApiException pinError = checkPin(a, pin);
            return pinError != null ? pinError : unlink(state, a);
        });
        if (result instanceof ApiException e) throw refused("DEVICE", "Deregistration refused for " + safe(vpa), e);
        log.add("INFO", "DEVICE", "Device deregistered for " + vpa);
        return map("vpa", vpa, "registered", false, "enrolmentCode", result);
    }

    /** Operator removal of a lost phone. The caller must already have checked the admin token. */
    public Map<String, Object> adminUnlink(String deviceId) {
        Map<String, Object> result = store.update(state -> {
            Store.Account a = state.accounts.values().stream()
                    .filter(x -> x.deviceId != null && x.deviceId.equals(deviceId)).findFirst()
                    .orElseThrow(() -> new ApiException(404, "UNKNOWN_DEVICE", "No such device"));
            String code = unlink(state, a);
            return map("vpa", a.vpa, "registered", false, "enrolmentCode", code);
        });
        log.add("WARN", "OPERATOR", "Device unlinked from " + result.get("vpa"));
        return result;
    }

    private String unlink(Store.State state, Store.Account a) {
        // Queued requests from this device can no longer be processed: reject them.
        for (String hash : new ArrayList<>(state.pending.keySet())) {
            Store.Pending p = state.pending.get(hash);
            Opened o = open(hash, p.wire);
            if (o.failure() == null && a.deviceId.equals(o.payment().get("deviceId"))) {
                keep(state, p, o.payment(), rejected(hash, "UNKNOWN_DEVICE"));
            }
        }
        a.deviceId = null;
        a.devicePublicKey = a.pinSalt = a.pinHash = null;
        a.registeredAt = 0;
        a.failedPins = 0;
        a.enrolmentCode = Crypto.randomCode();
        return a.enrolmentCode;
    }

    public Map<String, Object> balance(String vpa, String deviceId, String pin) {
        if (vpa == null || deviceId == null || pin == null) throw invalid();
        Object result = store.update(state -> {
            Store.Account a = state.accounts.get(vpa);
            if (a == null || !deviceId.equals(a.deviceId)) {
                // 401, never 404: the app treats 404 as "endpoint missing".
                return new ApiException(401, "UNKNOWN_DEVICE", "Device is not linked to this account");
            }
            ApiException pinError = checkPin(a, pin);
            return pinError != null ? pinError : money(a.balancePaise);
        });
        if (result instanceof ApiException e) throw refused("BALANCE", "Balance check refused for " + safe(vpa), e);
        return map("vpa", vpa, "balance", result);
    }

    private ApiException checkPin(Store.Account a, String pin) {
        if (a.failedPins >= MAX_PIN_FAILURES) {
            return new ApiException(423, "LOCKED", "Account locked after repeated wrong PINs");
        }
        if (!pinMatches(a, pin)) {
            a.failedPins++;
            return new ApiException(401, "WRONG_PIN", "Demo PIN is incorrect");
        }
        a.failedPins = 0;
        return null;
    }

    private static boolean pinMatches(Store.Account a, String pin) {
        return pin != null && PIN.matcher(pin).matches()
                && Crypto.same(a.pinHash, Crypto.pinHash(pin, a.pinSalt));
    }

    // ---------------------------------------------------------------- payments

    /**
     * Handles a bridge upload. Returns the final receipt, or empty while the request waits
     * for the operator. Repeat uploads are safe. An exception means nothing changed.
     */
    public Optional<Receipt> ingest(String packetId, String ciphertext, String bridge, int hops) {
        Optional<Receipt> result = process(packetId, ciphertext, bridge, hops);
        byte[] wire = Base64.getDecoder().decode(ciphertext);
        String hash = Crypto.sha256Hex(wire);
        synchronized (packets) {
            Seen old = packets.remove(hash);
            packets.put(hash, new Seen(wire, clock.millis(), safe(bridge), hops,
                    old == null ? 1 : old.uploads() + 1, result.map(Clearinghouse::label).orElse("PENDING")));
            if (packets.size() > 200) packets.remove(packets.keySet().iterator().next());
        }
        return result;
    }

    private record Seen(byte[] wire, long lastAt, String bridge, int hops, int uploads, String status) {}
    private final Map<String, Seen> packets = new LinkedHashMap<>();

    private Map<String, Object> summary(String hash, Seen s) {
        String status = receipt(hash).map(Clearinghouse::label).orElse(s.status());
        return map("packetHash", hash, "lastAt", s.lastAt(), "bridge", s.bridge(), "hops", s.hops(),
                "uploads", s.uploads(), "bytes", s.wire().length, "status", status);
    }

    /** Packets uploaded since the last restart, newest first. */
    public List<Map<String, Object>> packets() {
        Map<String, Seen> copy;
        synchronized (packets) { copy = new LinkedHashMap<>(packets); }
        List<Map<String, Object>> out = new ArrayList<>();
        copy.forEach((hash, s) -> out.add(0, summary(hash, s)));
        return out;
    }

    /** Operator view of one packet. The PIN is always masked. */
    public Map<String, Object> inspect(String hash) {
        Seen s;
        synchronized (packets) { s = packets.get(hash); }
        if (s == null) throw new ApiException(404, "NOT_FOUND", "Packet was not uploaded since the last restart");
        Map<String, Object> out = summary(hash, s);
        byte[] b = s.wire();
        if (b.length >= 284) {
            out.put("wrappedKey", "256 bytes, " + preview(b, 0));
            out.put("iv", preview(b, 256).substring(0, 24));
            out.put("encryptedData", (b.length - 284) + " bytes, " + preview(b, 268));
            out.put("authTag", preview(b, b.length - 16));
        }
        Opened o = open(hash, b);
        if (o.failure() == null) {
            Map<String, String> fields = new TreeMap<>(o.payment());
            if (fields.containsKey("pin")) fields.put("pin", "hidden");
            out.put("decrypted", fields);
        }
        out.put("receipt", receipt(hash).orElse(null));
        return out;
    }

    private static String preview(byte[] b, int from) {
        return HexFormat.of().formatHex(b, from, Math.min(b.length, from + 16));
    }

    private Optional<Receipt> process(String packetId, String ciphertext, String bridge, int hops) {
        if (packetId == null || ciphertext == null || ciphertext.length() > 12_000) throw invalidPacket();
        byte[] wire;
        try {
            wire = Base64.getDecoder().decode(ciphertext);
        } catch (IllegalArgumentException e) {
            throw invalidPacket();
        }
        // Hash the bytes, not the text: one payment has many Base64 spellings.
        String hash = Crypto.sha256Hex(wire);
        if (wire.length > MAX_PACKET_BYTES || !hash.substring(0, 32).equals(packetId)) {
            throw new ApiException(400, "PACKET_ID_MISMATCH", "packetId does not match the ciphertext");
        }
        Receipt stored = store.read(s -> s.receipts.get(hash));
        if (stored != null) return Optional.of(stored);
        if (store.read(s -> s.pending.containsKey(hash))) return Optional.empty();

        // Failures before the sender is authenticated are signed but not stored,
        // so strangers cannot fill the database or the review queue.
        Store.Pending request = new Store.Pending();
        request.wire = wire;
        request.bridge = safe(bridge);
        request.hops = Math.max(0, Math.min(hops, 99));
        request.receivedAt = clock.millis();
        Opened o = open(hash, wire);
        if (o.failure() != null) return Optional.of(noted(o.failure(), request));

        Optional<Receipt> result = store.update(state -> {
            Receipt raced = state.receipts.get(hash);
            if (raced != null) return Optional.of(raced);
            if (state.pending.containsKey(hash)) return Optional.<Receipt>empty();
            Store.Account sender = sender(state, o);
            if (sender == null) return Optional.of(rejected(hash, "UNKNOWN_DEVICE"));
            if (!Crypto.verifyDevice(sender.devicePublicKey, o.body(), o.signature())) {
                return Optional.of(rejected(hash, "BAD_SIGNATURE"));
            }
            if (reviewMode) {
                if (state.pending.size() >= 200) {
                    throw new ApiException(503, "REVIEW_QUEUE_FULL", "Review queue is full, retry later");
                }
                state.pending.put(hash, request);
                return Optional.<Receipt>empty();
            }
            Receipt receipt = decide(state, sender, o.payment(), hash);
            keep(state, request, o.payment(), receipt);
            return Optional.of(receipt);
        });
        if (result.isPresent()) noted(result.get(), request);
        else log.add("INFO", "BRIDGE", "Packet " + packetId.substring(0, 12) + " from " + request.bridge
                + " (" + request.hops + " hops) is waiting for review");
        return result;
    }

    public Optional<Receipt> receipt(String packetHash) {
        return Optional.ofNullable(store.read(s -> s.receipts.get(packetHash)));
    }

    /** Releases a queued request. Sending runs every check, so a wrong PIN can never succeed. */
    public Receipt resolve(String hash, boolean send) {
        Receipt receipt = store.update(state -> {
            Receipt done = state.receipts.get(hash);
            if (done != null) return done;
            Store.Pending p = state.pending.get(hash);
            if (p == null) throw new ApiException(404, "NO_SUCH_REQUEST", "Request is not in the queue");
            Opened o = open(hash, p.wire);
            Store.Account sender = o.failure() == null ? sender(state, o) : null;
            if (sender == null) throw new ApiException(409, "CANNOT_PROCESS", "Sender is no longer registered");
            Receipt r;
            if (send) {
                r = decide(state, sender, o.payment(), hash);
            } else {
                state.nonces.add(sender.deviceId + "|" + o.payment().get("nonce"));
                r = rejected(hash, "DECLINED");
            }
            keep(state, p, o.payment(), r);
            return r;
        });
        log.add("INFO", "OPERATOR", (send ? "Sent " : "Declined ") + receipt.packetId().substring(0, 12)
                + ": " + label(receipt));
        return receipt;
    }

    /** Queued requests, each with the result the checks would give now. */
    public List<PendingView> pending() {
        Map<String, Store.Pending> waiting = store.read(s -> new LinkedHashMap<>(s.pending));
        List<PendingView> views = new ArrayList<>();
        waiting.forEach((hash, p) -> {
            Opened o = open(hash, p.wire);
            if (o.failure() != null) return;
            String check = store.preview(state -> {
                Store.Account sender = sender(state, o);
                return sender == null ? "UNKNOWN_DEVICE" : label(decide(state, sender, o.payment(), hash));
            });
            views.add(new PendingView(hash, p.receivedAt, p.bridge, p.hops, o.payment().get("senderVpa"),
                    o.payment().get("receiverVpa"), o.payment().get("amount"), check));
        });
        return views;
    }

    // ---------------------------------------------------------------- operator views

    public List<AccountView> accounts(boolean includeSecrets) {
        return store.read(state -> state.accounts.values().stream()
                .map(a -> new AccountView(a.vpa, a.name, a.bank,
                        includeSecrets ? a.accountNumber : "XXXX" + a.accountNumber.substring(a.accountNumber.length() - 4),
                        a.ifsc, money(a.balancePaise), a.deviceId != null,
                        a.failedPins >= MAX_PIN_FAILURES,
                        includeSecrets ? a.deviceId : null,
                        includeSecrets && a.deviceId == null ? a.enrolmentCode : null))
                .toList());
    }

    public List<?> transactions() {
        return store.read(s -> {
            List<Store.Txn> newestFirst = new ArrayList<>(s.transactions);
            Collections.reverse(newestFirst);
            return newestFirst;
        });
    }

    public Map<String, Object> unlock(String vpa) {
        store.update(state -> {
            Store.Account a = state.accounts.get(vpa);
            if (a == null) throw new ApiException(404, "NO_SUCH_ACCOUNT", "No such account");
            a.failedPins = 0;
            return true;
        });
        log.add("WARN", "OPERATOR", "Account unlocked: " + vpa);
        return map("vpa", vpa, "locked", false);
    }

    // ---------------------------------------------------------------- internals

    private record Opened(Map<String, String> payment, byte[] body, byte[] signature, Receipt failure) {}

    private Opened open(String hash, byte[] wire) {
        try {
            byte[] plain = Crypto.decrypt(wire, encryptionKeys.getPrivate());
            Map<String, String> envelope = Json.parseFlat(new String(plain, StandardCharsets.UTF_8));
            byte[] body = Base64.getDecoder().decode(envelope.get("body"));
            byte[] signature = Base64.getDecoder().decode(envelope.get("signature"));
            Map<String, String> payment = Json.parseFlat(new String(body, StandardCharsets.UTF_8));
            return new Opened(payment, body, signature, null);
        } catch (GeneralSecurityException e) {
            return new Opened(null, null, null, rejected(hash, "DECRYPT_FAILED"));
        } catch (RuntimeException e) {
            return new Opened(null, null, null, rejected(hash, "BAD_PAYLOAD"));
        }
    }

    private static Store.Account sender(Store.State state, Opened o) {
        String deviceId = o.payment().get("deviceId");
        return state.accounts.values().stream()
                .filter(a -> a.deviceId != null && a.deviceId.equals(deviceId))
                .findFirst().orElse(null);
    }

    /** Business rules for a packet whose device signature has been verified. */
    private Receipt decide(Store.State state, Store.Account sender, Map<String, String> p, String hash) {
        String nonce = p.get("nonce");
        if (nonce == null || !ID.matcher(nonce).matches()) return rejected(hash, "BAD_PAYLOAD");
        if (!state.nonces.add(sender.deviceId + "|" + nonce)) return rejected(hash, "DUPLICATE_NONCE");
        if (!sender.vpa.equals(p.get("senderVpa"))) return rejected(hash, "WRONG_SENDER");

        long signedAt;
        try {
            signedAt = Long.parseLong(p.get("signedAt"));
        } catch (NumberFormatException e) {
            return rejected(hash, "BAD_PAYLOAD");
        }
        long now = clock.millis();
        if (signedAt < now - MAX_AGE_MS) return rejected(hash, "STALE");
        if (signedAt > now + MAX_SKEW_MS) return rejected(hash, "FUTURE_DATED");

        ApiException pinError = checkPin(sender, p.get("pin"));
        if (pinError != null) return rejected(hash, pinError.code);

        Store.Account receiver = state.accounts.get(p.get("receiverVpa"));
        if (receiver == null || receiver == sender) return rejected(hash, "UNKNOWN_RECEIVER");
        String amount = p.get("amount");
        if (amount == null || !AMOUNT.matcher(amount).matches()) return rejected(hash, "BAD_AMOUNT");
        long paise = new BigDecimal(amount).movePointRight(2).longValueExact();
        if (paise <= 0) return rejected(hash, "BAD_AMOUNT");
        if (sender.balancePaise < paise) return rejected(hash, "INSUFFICIENT_FUNDS");

        sender.balancePaise -= paise;
        receiver.balancePaise += paise;
        String id = String.format("TXN-%s-%04d", DAY.format(Instant.ofEpochMilli(now)), state.nextTransactionId++);
        return signed(hash, "SETTLED", "", id);
    }

    private void keep(Store.State state, Store.Pending from, Map<String, String> p, Receipt r) {
        state.receipts.put(r.packetHash(), r);
        state.pending.remove(r.packetHash());
        state.transactions.add(new Store.Txn(clock.millis(), r.packetId(), r.packetHash(), safeVpa(p.get("senderVpa")),
                safeVpa(p.get("receiverVpa")), safeVpa(p.get("amount")), r.outcome(), r.reason(),
                r.transactionId(), from.bridge, from.hops));
        while (state.transactions.size() > 1000) state.transactions.remove(0);
    }

    private Receipt noted(Receipt r, Store.Pending from) {
        log.add(r.outcome().equals("SETTLED") ? "INFO" : "WARN", "PAYMENT",
                "Packet " + r.packetId().substring(0, 12) + " from " + from.bridge + " (" + from.hops
                        + " hops): " + label(r));
        return r;
    }

    private Receipt rejected(String hash, String reason) {
        return signed(hash, "REJECTED", reason, "");
    }

    private Receipt signed(String hash, String outcome, String reason, String transactionId) {
        String id = hash.substring(0, 32);
        String at = Long.toString(clock.millis());
        String signature = Crypto.sign(
                Receipt.signedText(id, hash, outcome, reason, transactionId, at), receiptKeys.getPrivate());
        return new Receipt(id, hash, outcome, reason, transactionId, at, signature);
    }

    private ApiException refused(String category, String what, ApiException e) {
        log.add("WARN", category, what + ": " + e.code);
        return e;
    }

    private static String label(Receipt r) { return r.reason().isEmpty() ? r.outcome() : r.reason(); }
    private static String money(long paise) { return BigDecimal.valueOf(paise, 2).toPlainString(); }

    private static String safe(String s) {
        if (s == null) return "unknown";
        String t = s.replaceAll("[^A-Za-z0-9@._-]", "_");
        return t.substring(0, Math.min(t.length(), 64));
    }

    private static String safeVpa(String s) { return s == null ? "" : safe(s); }

    private static ApiException badCode() {
        return new ApiException(401, "INVALID_ENROLMENT_CODE", "Enrolment code is invalid or already used");
    }

    private static ApiException invalid() {
        return new ApiException(400, "INVALID_REQUEST", "Missing or malformed field");
    }

    private static ApiException invalidPacket() {
        return new ApiException(400, "INVALID_PACKET", "Packet is malformed");
    }

    static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }
}
