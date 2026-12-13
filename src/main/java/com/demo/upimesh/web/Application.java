package com.demo.upimesh.web;

import com.demo.upimesh.core.Api;
import com.demo.upimesh.core.Clearinghouse;
import java.nio.file.Path;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class Application {
    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }

    @Bean
    Api api(@Value("${upimesh.data-dir}") String dataDir, @Value("${upimesh.review}") boolean review,
            @Value("${upimesh.admin-token}") String adminToken) {
        return new Api(new Clearinghouse(Path.of(dataDir), Clock.systemUTC(), review), adminToken);
    }
}
