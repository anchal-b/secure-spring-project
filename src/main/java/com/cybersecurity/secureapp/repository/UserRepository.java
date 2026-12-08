package com.cybersecurity.secureapp.repository;

import java.util.Optional;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import com.cybersecurity.secureapp.model.Role;
import com.cybersecurity.secureapp.model.User;

/**
 * Every query uses "?" placeholders (parameterized queries). User input is sent to the
 * database separately from the SQL text, so it is always treated as data, never as code.
 * This is the fix for the SQL injection in vulnerable/VulnerableUserController.
 */
@Repository
public class UserRepository {

    private static final RowMapper<User> USER_MAPPER = (rs, rowNum) -> new User(
            rs.getInt("id"),
            rs.getString("username"),
            rs.getString("password_hash"),
            Role.valueOf(rs.getString("role")));

    private final JdbcTemplate jdbcTemplate;

    public UserRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<User> findByUsername(String username) {
        return jdbcTemplate.query(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                USER_MAPPER, username)
            .stream()
            .findFirst();
    }

    public boolean existsByUsername(String username) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM users WHERE username = ?", Integer.class, username);
        return count != null && count > 0;
    }

    public void save(String username, String passwordHash, Role role) {
        jdbcTemplate.update(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                username, passwordHash, role.name());
    }
}
