package com.demo.upimesh.core;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.time.Clock;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Runs attacks against the real rules on a throwaway server. Live accounts are never touched. */
final class Lab {
    record Result(String scenario, String expected, String actual, boolean passed) {}
    private static final Base64.Encoder B64 = Base64.getEncoder();

    static List<Result> run() {
        try {
            Path dir = Files.createTempDirectory("upimesh-lab");
            try {
                return scenarios(new Clearinghouse(dir, Clock.systemUTC(), false));
            } finally {
                File[] files = dir.toFile().listFiles();
                if (files != null) for (File f : files) f.delete();
                dir.toFile().delete();
            }
        } catch (Exception e) {
            throw new IllegalStateException("Lab failed", e);
        }
    }

    private static List<Result> scenarios(Clearinghouse h) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair phone = g.generateKeyPair(), attacker = g.generateKeyPair();
        h.register("alice@demo", h.accounts(true).get(0).enrolmentCode(), "1234", "lab-device-1",
                B64.encodeToString(phone.getPublic().getEncoded()));
        long now = System.currentTimeMillis();
        List<Result> out = new ArrayList<>();

        byte[] good = seal(h, phone, "100", "1234", now);
        add(out, "Genuine payment", "SETTLED", send(h, good));
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < 10; i++) ids.add(upload(h, good).transactionId());
        add(out, "Same packet from 10 bridges: debits", "1",
                ids.size() == 1 && h.transactions().size() == 1 ? "1" : "more than 1");
        byte[] changed = good.clone();
        changed[changed.length - 1] ^= 1;
        add(out, "Relay alters one bit", "DECRYPT_FAILED", send(h, changed));
        add(out, "Attacker signs as the sender", "BAD_SIGNATURE", send(h, seal(h, attacker, "100", "1234", now)));
        add(out, "Wrong PIN", "WRONG_PIN", send(h, seal(h, phone, "100", "9999", now)));
        add(out, "Payment older than 24 hours", "STALE", send(h, seal(h, phone, "100", "1234", now - 90_000_000L)));
        add(out, "Amount above balance", "INSUFFICIENT_FUNDS", send(h, seal(h, phone, "999999", "1234", now)));
        return out;
    }

    private static void add(List<Result> out, String name, String expected, String actual) {
        out.add(new Result(name, expected, actual, expected.equals(actual)));
    }

    private static Receipt upload(Clearinghouse h, byte[] wire) {
        return h.ingest(Crypto.sha256Hex(wire).substring(0, 32), B64.encodeToString(wire), "lab", 1).orElseThrow();
    }

    private static String send(Clearinghouse h, byte[] wire) {
        Receipt r = upload(h, wire);
        return r.reason().isEmpty() ? r.outcome() : r.reason();
    }

    private static byte[] seal(Clearinghouse h, KeyPair signer, String amount, String pin, long at) throws Exception {
        byte[] body = Json.write(Map.of("senderVpa", "alice@demo", "receiverVpa", "bob@demo", "amount", amount,
                "pin", pin, "nonce", UUID.randomUUID().toString(), "signedAt", at, "deviceId", "lab-device-1"))
                .getBytes(UTF_8);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(signer.getPrivate());
        s.update(body);
        byte[] envelope = Json.write(Map.of("body", B64.encodeToString(body),
                "signature", B64.encodeToString(s.sign()))).getBytes(UTF_8);
        PublicKey server = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(
                Base64.getDecoder().decode((String) h.publicKeys().get("encryptionPublicKey"))));
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey key = kg.generateKey();
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] sealed = aes.doFinal(envelope);
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
        rsa.init(Cipher.ENCRYPT_MODE, server, new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        return ByteBuffer.allocate(268 + sealed.length).put(rsa.doFinal(key.getEncoded())).put(iv).put(sealed).array();
    }
}
