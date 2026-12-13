package com.demo.upimesh;

import com.demo.upimesh.core.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Exercises every endpoint through Api, playing the part of the phones. Run with ./test.sh */
public class ClearinghouseCheck {
    static final long NOW = 1_797_150_000_000L;
    static final String ADMIN = "test-admin-token-0123456789";
    static final Clock CLOCK = Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC);
    static int passed;
    static Api api;

    static void check(String name, boolean ok) {
        if (!ok) throw new AssertionError("FAILED: " + name);
        passed++;
        System.out.println("ok  " + name);
    }

    static Api.Response call(String method, String path, String body, String token) {
        Map<String, String> headers = new HashMap<>();
        if (token != null) headers.put("X-Admin-Token", token);
        headers.put("X-Bridge-Node-Id", "bridge-1");
        headers.put("X-Hop-Count", "2");
        return api.handle(method, path, headers::get, body);
    }

    static Api.Response post(String path, String body) { return call("POST", path, body, null); }
    static Api.Response admin(String method, String path) { return call(method, path, null, ADMIN); }
    static Api.Response ingest(Phone.Packet p) { return post("/api/bridge/ingest", p.json()); }

    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    static boolean is(Api.Response r, int status, String name, String value) {
        return r.status() == status && value.equals(field(r.body(), name));
    }

    static String balance(String vpa) {
        return field(admin("GET", "/api/accounts/" + vpa + "/balance").body(), "balance");
    }

    static String enrolmentCode(String vpa) {
        for (var a : api.house().accounts(true)) if (a.vpa().equals(vpa)) return a.enrolmentCode();
        throw new AssertionError(vpa);
    }

    static String serverKey() {
        return field(call("GET", "/api/keys/public", null, null).body(), "encryptionPublicKey");
    }

    static boolean receiptSigned(String json) throws Exception {
        String text = Receipt.signedText(field(json, "packetId"), field(json, "packetHash"),
                field(json, "outcome"), field(json, "reason"), field(json, "transactionId"),
                field(json, "settledAt"));
        String key = field(call("GET", "/api/keys/public", null, null).body(), "receiptPublicKey");
        Signature v = Signature.getInstance("SHA256withRSA");
        v.initVerify(KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(key))));
        v.update(text.getBytes(UTF_8));
        return v.verify(Base64.getDecoder().decode(field(json, "serverSignature")));
    }

    static Phone.Packet pay(Phone from, String to, String amount, String pin) throws Exception {
        return from.seal(serverKey(), from.instruction(to, amount, pin, NOW));
    }

    static void contractVectors() {
        String instruction = "{\"senderVpa\":\"alice@demo\",\"receiverVpa\":\"bob@demo\",\"amount\":\"150.00\","
                + "\"pin\":\"123456\",\"nonce\":\"550e8400-e29b-41d4-a716-446655440000\","
                + "\"signedAt\":1797150000000,\"deviceId\":\"11111111-2222-4333-8444-555555555555\"}";
        String deviceKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJSrhSiSXhdDVKm838IwQrI8KwsuLHBe05hnvS1ARbYBJk+KyO3bBfx2Ml+lvS78ti8J+NWDIZDao/6UtcvKopg==";
        String signature = "MEYCIQCNDL7370fYqlzNzO5ttykkRwhIV291KJ2QBLRknSNu4QIhAKguYAxwj0AdcSnraWHmvFFeysSGiUZb6OK22+eZ8EpI";
        check("contract vector: device signature verifies", Crypto.verifyDevice(
                Base64.getDecoder().decode(deviceKey), instruction.getBytes(UTF_8),
                Base64.getDecoder().decode(signature)));
        String hash = "8b0144c8c931e6a4a5172d6da325050bc375bac1d203d3cf4c61322bfa8e9f9f";
        check("contract vector: receipt signing text", Receipt.signedText(hash.substring(0, 32), hash,
                "SETTLED", "", "TXN-20261213-0001", "1797150012000").equals(
                "v1|8b0144c8c931e6a4a5172d6da325050b|" + hash + "|SETTLED||TXN-20261213-0001|1797150012000"));
    }

    public static void main(String[] args) throws Exception {
        contractVectors();
        Path dir = Files.createTempDirectory("upimesh");
        for (String bad : Arrays.asList(null, "", "short", "demo-admin-token")) {
            try {
                new Api(new Clearinghouse(dir, CLOCK, false), bad);
                check("weak admin token refused", false);
            } catch (IllegalStateException expected) { }
        }
        check("weak admin tokens refused at startup", true);
        api = new Api(new Clearinghouse(dir, CLOCK, false), ADMIN);

        // Devices
        Phone alice = new Phone("alice@demo");
        String code = enrolmentCode("alice@demo");
        check("wrong enrolment code: 401", is(post("/api/devices/register",
                alice.registration("WRONG", "123456")), 401, "error", "INVALID_ENROLMENT_CODE"));
        Api.Response reg = post("/api/devices/register", alice.registration(code, "123456"));
        check("register returns contract fields", reg.status() == 200 && reg.body().contains("\"registeredAt\":" + NOW)
                && field(reg.body(), "receiptPublicKey") != null && field(reg.body(), "encryptionPublicKey") != null);
        check("repeat registration is harmless",
                post("/api/devices/register", alice.registration(code, "123456")).body().equals(reg.body()));
        check("used code on another phone: 409", is(post("/api/devices/register",
                new Phone("alice@demo").registration(code, "123456")), 409, "error", "ENROLMENT_CODE_USED"));
        check("malformed JSON: 400", is(post("/api/devices/register", "{nope"), 400, "error", "INVALID_REQUEST"));
        check("balance with PIN", is(post("/api/accounts/balance", alice.credentials("123456")), 200, "balance", "5000.00"));
        check("balance with wrong PIN: 401",
                is(post("/api/accounts/balance", alice.credentials("000000")), 401, "error", "WRONG_PIN"));
        check("balance for unknown device: 401, not 404", is(post("/api/accounts/balance",
                new Phone("alice@demo").credentials("123456")), 401, "error", "UNKNOWN_DEVICE"));

        // Settlement
        Phone.Packet p = pay(alice, "bob@demo", "150.00", "123456");
        Api.Response first = ingest(p);
        check("payment settles with TXN id", is(first, 200, "outcome", "SETTLED")
                && "TXN-20261213-0001".equals(field(first.body(), "transactionId"))
                && "".equals(field(first.body(), "reason")));
        check("receipt signature verifies", receiptSigned(first.body()));
        check("duplicate returns identical receipt", ingest(p).body().equals(first.body()));
        check("re-encoded Base64 does not settle twice", ingest(new Phone.Packet(p.id(), p.hash(),
                p.ciphertext().replace("=", ""))).body().equals(first.body()) && balance("bob@demo").equals("5150.00"));
        check("receipt lookup", call("GET", "/api/receipts/" + p.hash(), null, null).body().equals(first.body()));
        check("unknown receipt: 404", call("GET", "/api/receipts/abc", null, null).status() == 404);
        check("wrong packetId: 400", is(ingest(new Phone.Packet("0".repeat(32), p.hash(), p.ciphertext())),
                400, "error", "PACKET_ID_MISMATCH"));
        byte[] changed = Base64.getDecoder().decode(p.ciphertext());
        changed[changed.length - 1] ^= 1;
        check("tampered packet rejected", is(ingest(Phone.packet(changed)), 200, "reason", "DECRYPT_FAILED"));
        check("unregistered phone rejected",
                is(ingest(pay(new Phone("alice@demo"), "bob@demo", "1", "123456")), 200, "reason", "UNKNOWN_DEVICE"));
        check("old payment rejected", is(ingest(alice.seal(serverKey(), alice.instruction("bob@demo", "1", "123456",
                NOW - 90_000_000L))), 200, "reason", "STALE"));
        check("overspend rejected",
                is(ingest(pay(alice, "bob@demo", "999999", "123456")), 200, "reason", "INSUFFICIENT_FUNDS"));

        Phone.Packet storm = pay(alice, "carol@demo", "100", "123456");
        ExecutorService pool = Executors.newFixedThreadPool(20);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<String>> results = new ArrayList<>();
        for (int i = 0; i < 20; i++) results.add(pool.submit(() -> { start.await(); return ingest(storm).body(); }));
        start.countDown();
        Set<String> distinct = new HashSet<>();
        for (Future<String> f : results) distinct.add(f.get());
        pool.shutdown();
        check("20 simultaneous uploads settle once", distinct.size() == 1 && balance("carol@demo").equals("5100.00"));

        // Access control
        for (String route : List.of("GET /api/transactions", "GET /api/logs", "GET /api/accounts/summary",
                "GET /api/accounts/alice@demo", "GET /api/accounts/alice@demo/balance", "GET /api/admin/accounts",
                "GET /api/review", "POST /api/review/mode", "DELETE /api/devices/" + alice.deviceId)) {
            String[] r = route.split(" ");
            if (call(r[0], r[1], null, "wrong").status() != 403) throw new AssertionError("open: " + route);
        }
        check("operator routes need the admin token", true);
        check("transactions and logs listed", admin("GET", "/api/transactions").body().contains("\"bridge\":\"bridge-1\"")
                && admin("GET", "/api/logs").body().contains("SETTLED"));
        check("logs hold no PIN", !admin("GET", "/api/logs").body().contains("123456\""));

        // Review mode
        check("review mode switched on", call("POST", "/api/review/mode", "{\"enabled\":true}", ADMIN).status() == 200);
        Phone.Packet q = pay(alice, "bob@demo", "10", "123456");
        String before = balance("alice@demo");
        Api.Response waiting = ingest(q);
        check("upload returns 202 with packetHash", is(waiting, 202, "status", "PENDING")
                && q.hash().equals(field(waiting.body(), "packetHash")));
        check("nothing moves while pending", ingest(q).status() == 202 && balance("alice@demo").equals(before));
        check("queue shows one request", admin("GET", "/api/review").body().contains("\"check\":\"SETTLED\""));
        api = new Api(new Clearinghouse(dir, CLOCK, true), ADMIN);
        check("queue survives restart", ingest(q).status() == 202);
        check("send settles", is(admin("POST", "/api/review/" + q.hash() + "/send"), 200, "outcome", "SETTLED"));
        check("bridge then gets the receipt", is(ingest(q), 200, "outcome", "SETTLED"));
        check("keys and receipts survive restart",
                call("GET", "/api/receipts/" + p.hash(), null, null).body().equals(first.body()));

        Phone.Packet bad = pay(alice, "bob@demo", "10", "000000");
        ingest(bad);
        for (int i = 0; i < 6; i++) admin("GET", "/api/review");
        check("previewing does not count PIN failures",
                post("/api/accounts/balance", alice.credentials("123456")).status() == 200);
        check("wrong PIN cannot be sent as success",
                is(admin("POST", "/api/review/" + bad.hash() + "/send"), 200, "reason", "WRONG_PIN"));
        Phone.Packet no = pay(alice, "bob@demo", "10", "123456");
        ingest(no);
        Api.Response declined = admin("POST", "/api/review/" + no.hash() + "/decline");
        check("decline is signed", is(declined, 200, "reason", "DECLINED") && receiptSigned(declined.body()));

        // Lockout and unlock
        for (int i = 0; i < 5; i++) post("/api/accounts/balance", alice.credentials("000000"));
        check("locked after 5 wrong PINs: 423",
                is(post("/api/accounts/balance", alice.credentials("123456")), 423, "error", "LOCKED"));
        check("locked account cannot deregister",
                is(post("/api/devices/deregister", alice.credentials("123456")), 423, "error", "LOCKED"));
        check("operator unlock", admin("POST", "/api/admin/accounts/alice@demo/unlock").status() == 200
                && post("/api/accounts/balance", alice.credentials("123456")).status() == 200);

        // Deregistration
        check("deregister by a stranger: 403", is(post("/api/devices/deregister",
                new Phone("alice@demo").credentials("123456")), 403, "error", "DEREGISTER_REFUSED"));
        Phone.Packet orphan = pay(alice, "bob@demo", "10", "123456");
        ingest(orphan);
        Api.Response gone = post("/api/devices/deregister", alice.credentials("123456"));
        check("deregister returns a fresh code", gone.status() == 200 && gone.body().contains("\"registered\":false")
                && !code.equals(field(gone.body(), "enrolmentCode")));
        check("queued request of that phone is rejected", is(ingest(orphan), 200, "reason", "UNKNOWN_DEVICE"));
        Phone replacement = new Phone("alice@demo");
        check("old code no longer works",
                post("/api/devices/register", replacement.registration(code, "654321")).status() == 401);
        check("new phone registers with new code", post("/api/devices/register",
                replacement.registration(field(gone.body(), "enrolmentCode"), "654321")).status() == 200);
        check("admin DELETE unlinks", admin("DELETE", "/api/devices/" + replacement.deviceId).status() == 200
                && enrolmentCode("alice@demo") != null);

        // A failed disk write changes nothing, so the bridge can retry.
        api = new Api(new Clearinghouse(dir, CLOCK, false), ADMIN);
        Phone bob = new Phone("bob@demo");
        post("/api/devices/register", bob.registration(enrolmentCode("bob@demo"), "1234"));
        Phone.Packet retry = pay(bob, "carol@demo", "20", "1234");
        String held = balance("bob@demo");
        Files.createDirectory(dir.resolve("state.tmp"));
        check("storage failure: 503", ingest(retry).status() == 503 && balance("bob@demo").equals(held));
        Files.delete(dir.resolve("state.tmp"));
        check("retry then settles", is(ingest(retry), 200, "outcome", "SETTLED"));

        String lab = call("POST", "/api/lab", null, ADMIN).body();
        check("security lab scenarios all behave", lab.contains("\"passed\":true") && !lab.contains("\"passed\":false"));
        check("security lab needs the admin token", call("POST", "/api/lab", null, null).status() == 403);
        String user = "{\"vpa\":\"dev@demo\",\"name\":\"Dev Demo\",\"bank\":\"Demo Co-op Bank\",\"balance\":\"250\"}";
        check("add user needs the admin token", post("/api/admin/users", user).status() == 403);
        check("operator adds a user", call("POST", "/api/admin/users", user, ADMIN).status() == 200
                && balance("dev@demo").equals("250.00"));
        check("duplicate user: 409", call("POST", "/api/admin/users", user, ADMIN).status() == 409);
        check("summary masks account numbers",
                admin("GET", "/api/accounts/summary").body().contains("\"accountNumber\":\"XXXX"));
        check("operator removes a user", admin("DELETE", "/api/admin/users/dev@demo").status() == 200
                && admin("GET", "/api/accounts/dev@demo").status() == 404);
        check("any VPA handle accepted", call("POST", "/api/admin/users",
                user.replace("dev@demo", "Dev.K@okaxis"), ADMIN).status() == 200);
        Phone.Packet seen = pay(bob, "carol@demo", "1", "1234");
        ingest(seen);
        String view = admin("GET", "/api/packets/" + seen.hash()).body();
        check("packet inspector shows fields and hides PIN", view.contains("\"receiverVpa\":\"carol@demo\"")
                && view.contains("\"pin\":\"hidden\"") && !view.contains("\"1234\""));
        check("packet views need the admin token", call("GET", "/api/packets", null, null).status() == 403);
        System.out.println(passed + " checks passed");
    }
}
