package com.common.auth;

import com.common.auth.config.CommonAuthProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(CommonAuthProperties.class)
public class CommonAuthApplication {

    public static void main(String[] args) {
        SpringApplication.run(CommonAuthApplication.class, args);
    }
}
