package com.cybersecurity.secureapp.vulnerable;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;

/**
 * INTENTIONALLY INSECURE: opens /vulnerable/** to everyone so the "before" endpoints can be
 * attacked in a demo. Only active with the "vulnerable" profile; the secure endpoints keep
 * their normal rules from SecurityConfig.
 */
@Configuration
@Profile("vulnerable")
public class VulnerableSecurityConfig {

    @Bean
    @Order(1)
    public SecurityFilterChain vulnerableChain(HttpSecurity http) throws Exception {
        http.securityMatcher("/vulnerable/**")
            .csrf(AbstractHttpConfigurer::disable)
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }
}
