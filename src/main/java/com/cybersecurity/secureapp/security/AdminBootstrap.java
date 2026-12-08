package com.cybersecurity.secureapp.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import com.cybersecurity.secureapp.model.Role;
import com.cybersecurity.secureapp.service.UserService;

/**
 * Creates the admin account from the ADMIN_PASSWORD environment variable. This replaces the
 * old data.sql seed, which stored a default plaintext password ("admin123") in source code.
 */
@Component
public class AdminBootstrap implements ApplicationRunner {

    private static final Logger LOG = LoggerFactory.getLogger(AdminBootstrap.class);

    private final UserService userService;
    private final String username;
    private final String password;

    public AdminBootstrap(UserService userService,
                          @Value("${security.admin.username:admin}") String username,
                          @Value("${security.admin.password:}") String password) {
        this.userService = userService;
        this.username = username;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (password == null || password.isBlank()) {
            LOG.info("ADMIN_PASSWORD not set; no admin account created.");
            return;
        }
        if (userService.findByUsername(username).isEmpty()) {
            userService.createUser(username, password, Role.ADMIN);
        }
    }
}
