package com.demo.upimesh.standalone;

import com.demo.upimesh.core.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Clock;
import java.util.*;
import java.util.concurrent.*;

/** Runs the same API with only the JDK. Run with ./run.sh */
public final class StandaloneServer {
    private static final Map<String, String> FILES = Map.of("/", "index.html", "/index.html", "index.html",
            "/styles.css", "styles.css", "/app.js", "app.js");
    private static final Map<String, String> TYPES = Map.of("html", "text/html", "css", "text/css",
            "js", "text/javascript");

    public static void main(String[] args) throws IOException {
        Map<String, String> env = System.getenv();
        Path data = Path.of(env.getOrDefault("UPIMESH_DATA_DIR", System.getProperty("user.home") + "/.upimesh-server"));
        Path web = Path.of(args.length > 0 ? args[0] : "src/main/resources/static");
        int port = Integer.parseInt(env.getOrDefault("PORT", "8081"));
        boolean review = Boolean.parseBoolean(env.getOrDefault("UPIMESH_REVIEW", "true"));
        Api api = new Api(new Clearinghouse(data, Clock.systemUTC(), review), env.get("UPIMESH_ADMIN_TOKEN"));

        // Loopback only: phones reach it through the HTTPS tunnel on this machine.
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", x -> {
            try (x) {
                serve(api, web, x);
            } catch (IOException e) {
                // The client went away.
            }
        });
        server.start();
        System.out.println("Listening on http://localhost:" + port);
    }

    private static void serve(Api api, Path web, HttpExchange x) throws IOException {
        String path = x.getRequestURI().getPath();
        var h = x.getResponseHeaders();
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Referrer-Policy", "no-referrer");
        h.set("Cache-Control", "no-store");
        h.set("Content-Security-Policy", "default-src 'self'");

        if (path.equals("/api/stream")) {
            stream(api, x);
        } else if (path.startsWith("/api/")) {
            byte[] body = x.getRequestBody().readNBytes(40_000);
            Api.Response r = api.handle(x.getRequestMethod(), path, x.getRequestHeaders()::getFirst,
                    new String(body, StandardCharsets.UTF_8));
            send(x, r.status(), "application/json", r.body().getBytes(StandardCharsets.UTF_8));
        } else if (FILES.containsKey(path)) {
            String name = FILES.get(path);
            send(x, 200, TYPES.get(name.substring(name.indexOf('.') + 1)), Files.readAllBytes(web.resolve(name)));
        } else {
            send(x, 404, "text/plain", "Not found".getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void send(HttpExchange x, int status, String type, byte[] body) throws IOException {
        x.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        x.sendResponseHeaders(status, body.length);
        x.getResponseBody().write(body);
    }

    private static void stream(Api api, HttpExchange x) throws IOException {
        if (!api.isAdmin(x.getRequestHeaders().getFirst("X-Admin-Token"))) {
            send(x, 403, "text/plain", "Forbidden".getBytes(StandardCharsets.UTF_8));
            return;
        }
        x.getResponseHeaders().set("Content-Type", "text/event-stream");
        x.sendResponseHeaders(200, 0);
        BlockingQueue<Logbook.Entry> queue = new LinkedBlockingQueue<>(1000);
        Runnable stop = api.house().log().subscribe(queue::offer);
        try {
            OutputStream out = x.getResponseBody();
            while (true) {
                Logbook.Entry e = queue.poll(15, TimeUnit.SECONDS);
                out.write((e == null ? ": keep-alive\n\n" : "data: " + Json.write(e) + "\n\n")
                        .getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            stop.run();
        }
    }
}
