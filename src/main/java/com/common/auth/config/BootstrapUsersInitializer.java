package com.common.auth.config;

import com.common.auth.service.AuthService;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class BootstrapUsersInitializer implements ApplicationRunner {

    private final CommonAuthProperties properties;
    private final AuthService authService;

    public BootstrapUsersInitializer(CommonAuthProperties properties, AuthService authService) {
        this.properties = properties;
        this.authService = authService;
    }

    @Override
    public void run(ApplicationArguments args) {
        var bootstrap = properties.bootstrap();
        if (bootstrap == null || !bootstrap.enabled()) {
            return;
        }
        authService.ensureBootstrapUser(
                bootstrap.adminUsername(),
                bootstrap.adminEmail(),
                bootstrap.adminPassword(),
                "ADMIN,USER"
        );
        authService.ensureBootstrapUser(
                bootstrap.importerUsername(),
                null,
                bootstrap.importerPassword(),
                "SYSTEM,USER"
        );
        authService.ensureBootstrapUser(
                bootstrap.loaderUsername(),
                null,
                bootstrap.loaderPassword(),
                "SYSTEM,USER"
        );
    }
}
