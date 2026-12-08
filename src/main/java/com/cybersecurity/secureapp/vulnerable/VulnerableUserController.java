package com.cybersecurity.secureapp.vulnerable;

import java.util.List;
import java.util.Map;

import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * ============================================================================
 *  INTENTIONALLY VULNERABLE: the "before" version, kept for threat modeling.
 *  Only loaded with the "vulnerable" Spring profile. Never deploy this.
 *  The secure equivalents are in the controller, repository and security packages.
 * ============================================================================
 *
 * STRIDE findings in this class:
 *  - Tampering / Information disclosure: SQL built by string concatenation (SQL injection).
 *    Try GET /vulnerable/users/' OR '1'='1  -> returns every user and password.
 *    Fixed in: repository/UserRepository (parameterized queries).
 *  - Information disclosure: passwords stored and returned in plain text.
 *    Fixed in: service/UserService (BCrypt) and dto/UserResponse (no password field).
 *  - Spoofing: hard-coded credentials (see HardcodedSecret).
 *    Fixed in: controller/AuthController (BCrypt + JWT) and AdminBootstrap (env variable).
 *  - Elevation of privilege: no authentication or authorization on any endpoint.
 *    Fixed in: security/SecurityConfig (deny by default + RBAC).
 */
@RestController
@RequestMapping("/vulnerable")
@Profile("vulnerable")
public class VulnerableUserController {

    private final JdbcTemplate jdbcTemplate;

    public VulnerableUserController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    // VULNERABLE: user input pasted straight into SQL.
    @GetMapping("/users/{username}")
    public List<Map<String, Object>> getUser(@PathVariable String username) {
        String sql = "SELECT * FROM users WHERE username = '" + username + "'";
        return jdbcTemplate.queryForList(sql);
    }

    // VULNERABLE: SQL injection, and the password is stored in plain text.
    @PostMapping("/users")
    public String createUser(@RequestBody Map<String, String> user) {
        jdbcTemplate.execute(
            "INSERT INTO users(username, password_hash) VALUES ('"
            + user.get("username") + "','" + user.get("password") + "')");
        return "User created";
    }

    // VULNERABLE: broken authentication with a hard-coded password and no token.
    @PostMapping("/auth/login")
    public String login(@RequestParam String username, @RequestParam String password) {
        if ("admin".equals(username) && HardcodedSecret.DB_PASSWORD.equals(password)) {
            return "Login successful";
        }
        return "Login failed";
    }
}
