package com.demo.upimesh.web;

import com.demo.upimesh.core.Api;
import com.demo.upimesh.core.Json;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/** Passes HTTP requests to {@link Api}, where all endpoint rules live. */
@RestController
public class ApiController {
    private final Api api;

    ApiController(Api api) {
        this.api = api;
    }

    @RequestMapping("/api/**")
    void handle(HttpServletRequest request, HttpServletResponse response) throws IOException {
        byte[] body = request.getInputStream().readNBytes(40_000);
        Api.Response r = api.handle(request.getMethod(), request.getRequestURI(), request::getHeader,
                new String(body, java.nio.charset.StandardCharsets.UTF_8));
        response.setStatus(r.status());
        response.setContentType("application/json;charset=UTF-8");
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.getWriter().write(r.body());
    }

    @GetMapping("/api/stream")
    SseEmitter stream(@RequestHeader(value = "X-Admin-Token", defaultValue = "") String token,
                      HttpServletResponse response) {
        if (!api.isAdmin(token)) {
            response.setStatus(403);
            return null;
        }
        SseEmitter emitter = new SseEmitter(0L);
        Runnable[] stop = new Runnable[1];
        stop[0] = api.house().log().subscribe(entry -> {
            try {
                emitter.send(SseEmitter.event().data(Json.write(entry)));
            } catch (IOException | IllegalStateException e) {
                emitter.complete();
                if (stop[0] != null) stop[0].run();
            }
        });
        emitter.onCompletion(stop[0]);
        emitter.onTimeout(stop[0]);
        return emitter;
    }
}
