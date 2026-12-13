package com.demo.upimesh.core;

import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.function.Function;

/**
 * Every endpoint, status code and access rule in one place, independent of the HTTP server.
 * GET /api/stream is the only route handled by the server itself.
 */
public final class Api {
    public record Response(int status, String body) {}

    private static final int MAX_BODY = 32_000;
    private final Clearinghouse house;
    private final byte[] adminToken;

    public Api(Clearinghouse house, String adminToken) {
        if (adminToken == null || adminToken.length() < 16 || adminToken.equals("demo-admin-token")
                || adminToken.startsWith("choose-")) {
            throw new IllegalStateException(
                    "Set UPIMESH_ADMIN_TOKEN to your own random value of at least 16 characters");
        }
        this.house = house;
        this.adminToken = adminToken.getBytes(StandardCharsets.UTF_8);
    }

    public Clearinghouse house() { return house; }

    public boolean isAdmin(String token) {
        return token != null && MessageDigest.isEqual(token.getBytes(StandardCharsets.UTF_8), adminToken);
    }

    /** @param header looks up a request header by name, returning null when absent */
    public Response handle(String method, String path, Function<String, String> header, String body) {
        try {
            if (body != null && body.length() > MAX_BODY) {
                throw new ApiException(413, "TOO_LARGE", "Request body is too large");
            }
            return route(method, path.split("/"), header, body);
        } catch (ApiException e) {
            return error(e.status, e.code, e.getMessage());
        } catch (IllegalArgumentException e) {
            return error(400, "INVALID_REQUEST", "Malformed request");
        } catch (UncheckedIOException e) {
            System.err.println("Storage failure: " + e);
            return error(503, "RETRY_LATER", "Storage is unavailable, retry later");
        }
    }

    // path "/api/x/y" splits into ["", "api", "x", "y"]
    private Response route(String method, String[] p, Function<String, String> header, String body) {
        if (p.length < 3 || !p[1].equals("api")) return notFound();
        String route = method + " " + p[2];
        int n = p.length;

        // Public routes used by the phones.
        if (route.equals("GET health") && n == 3) return ok(house.health());
        if (route.equals("GET keys") && n == 4 && p[3].equals("public")) return ok(house.publicKeys());
        if (route.equals("POST devices") && n == 4 && p[3].equals("register")) {
            Map<String, String> r = json(body);
            return ok(house.register(r.get("vpa"), r.get("enrolmentCode"), r.get("pin"),
                    r.get("deviceId"), r.get("publicKey")));
        }
        if (route.equals("POST devices") && n == 4 && p[3].equals("deregister")) {
            Map<String, String> r = json(body);
            return ok(house.deregister(r.get("vpa"), r.get("deviceId"), r.get("pin")));
        }
        if (route.equals("POST accounts") && n == 4 && p[3].equals("balance")) {
            Map<String, String> r = json(body);
            return ok(house.balance(r.get("vpa"), r.get("deviceId"), r.get("pin")));
        }
        if (route.equals("POST bridge") && n == 4 && p[3].equals("ingest")) {
            Map<String, String> r = json(body);
            String hops = header.apply("X-Hop-Count");
            Optional<Receipt> receipt = house.ingest(r.get("packetId"), r.get("ciphertext"),
                    header.apply("X-Bridge-Node-Id"), hops == null ? 0 : Integer.parseInt(hops));
            if (receipt.isPresent()) return ok(receipt.get());
            byte[] wire = Base64.getDecoder().decode(r.get("ciphertext"));
            return new Response(202, Json.write(Clearinghouse.map(
                    "status", "PENDING", "packetId", r.get("packetId"), "packetHash", Crypto.sha256Hex(wire))));
        }
        if (route.equals("GET receipts") && n == 4) {
            return house.receipt(p[3]).map(Api::ok)
                    .orElseGet(() -> error(404, "NOT_FOUND", "No receipt for this packet"));
        }

        // Everything below is for the operator. The contract's phone app needs none of it;
        // its fallback routes are only used if the POST routes above are missing.
        if (!isAdmin(header.apply("X-Admin-Token"))) {
            return error(403, "FORBIDDEN", "Admin token required");
        }
        if (route.equals("DELETE devices") && n == 4) return ok(house.adminUnlink(p[3]));
        if (route.equals("GET accounts") && n == 4 && p[3].equals("summary")) return ok(house.accounts(false));
        if (route.equals("GET accounts") && (n == 4 || (n == 5 && p[4].equals("balance")))) {
            return house.accounts(false).stream().filter(a -> a.vpa().equals(p[3])).findFirst()
                    .map(a -> ok(Clearinghouse.map("vpa", a.vpa(), "balance", a.balance())))
                    .orElseGet(() -> error(404, "NO_SUCH_ACCOUNT", "No such account"));
        }
        if (route.equals("GET transactions") && n == 3) return ok(house.transactions());
        if (route.equals("GET logs") && n == 3) return ok(house.log().recent());
        if (route.equals("GET review") && n == 3) return ok(house.pending());
        if (route.equals("POST review") && n == 4 && p[3].equals("mode")) {
            String enabled = json(body).get("enabled");
            if (!"true".equals(enabled) && !"false".equals(enabled)) {
                throw new IllegalArgumentException("enabled");
            }
            house.setReviewMode(enabled.equals("true"));
            return ok(Clearinghouse.map("reviewMode", house.reviewMode()));
        }
        if (route.equals("POST review") && n == 5 && (p[4].equals("send") || p[4].equals("decline"))) {
            return ok(house.resolve(p[3], p[4].equals("send")));
        }
        if (route.equals("GET admin") && n == 4 && p[3].equals("accounts")) return ok(house.accounts(true));
        if (route.equals("POST admin") && n == 6 && p[3].equals("accounts") && p[5].equals("unlock")) {
            return ok(house.unlock(p[4]));
        }
        if (route.equals("POST admin") && n == 4 && p[3].equals("users")) {
            Map<String, String> r = json(body);
            return ok(house.addUser(r.get("vpa"), r.get("name"), r.get("bank"), r.get("balance")));
        }
        if (route.equals("DELETE admin") && n == 5 && p[3].equals("users")) return ok(house.removeUser(p[4]));
        if (route.equals("GET packets") && n == 3) return ok(house.packets());
        if (route.equals("GET packets") && n == 4) return ok(house.inspect(p[3]));
        if (route.equals("POST lab") && n == 3) return ok(Lab.run());
        return notFound();
    }

    private static Map<String, String> json(String body) {
        return Json.parseFlat(body == null ? "" : body);
    }

    private static Response ok(Object value) { return new Response(200, Json.write(value)); }
    private static Response notFound() { return error(404, "NOT_FOUND", "No such endpoint"); }

    private static Response error(int status, String code, String message) {
        return new Response(status, Json.write(Clearinghouse.map("error", code, "message", message)));
    }
}
