package com.demo.upimesh.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.*;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.*;

/** All cryptography used by the server. */
public final class Crypto {
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Loads a persisted RSA key pair, creating it on first start. */
    static KeyPair loadOrCreate(Path dir, String name) {
        Path priv = dir.resolve(name + ".key"), pub = dir.resolve(name + ".pub");
        try {
            if (Files.exists(priv) && Files.exists(pub)) {
                KeyFactory f = KeyFactory.getInstance("RSA");
                return new KeyPair(
                        f.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(pub))),
                        f.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(priv))));
            }
            if (Files.exists(priv) || Files.exists(pub)) {
                throw new IllegalStateException("Incomplete key pair: " + name);
            }
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            KeyPair pair = g.generateKeyPair();
            Files.write(priv, pair.getPrivate().getEncoded());
            priv.toFile().setReadable(false, false);
            priv.toFile().setReadable(true, true);
            Files.write(pub, pair.getPublic().getEncoded());
            return pair;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Wire format: 256-byte RSA-OAEP key | 12-byte IV | AES-GCM ciphertext and tag. */
    static byte[] decrypt(byte[] wire, PrivateKey key) throws GeneralSecurityException {
        if (wire.length < 256 + 12 + 16) throw new GeneralSecurityException("too short");
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsa.init(Cipher.DECRYPT_MODE, key, OAEP);
        byte[] aesKey = rsa.doFinal(wire, 0, 256);
        if (aesKey.length != 32) throw new GeneralSecurityException("not an AES-256 key");
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(128, wire, 256, 12));
        return aes.doFinal(wire, 268, wire.length - 268);
    }

    static PublicKey ecPublicKey(byte[] x509) throws GeneralSecurityException {
        PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(x509));
        int bits = ((java.security.interfaces.ECPublicKey) key).getParams().getOrder().bitLength();
        if (bits != 256) throw new GeneralSecurityException("P-256 required");
        return key;
    }

    public static boolean verifyDevice(byte[] x509, byte[] body, byte[] signature) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(ecPublicKey(x509));
            s.update(body);
            return s.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    static String sign(String text, PrivateKey key) {
        try {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initSign(key);
            s.update(text.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(s.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] salt() {
        byte[] s = new byte[16];
        RANDOM.nextBytes(s);
        return s;
    }

    static byte[] pinHash(String pin, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, 210_000, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean same(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    static String randomCode() {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 10; i++) b.append(alphabet.charAt(RANDOM.nextInt(alphabet.length())));
        return b.toString();
    }
}
