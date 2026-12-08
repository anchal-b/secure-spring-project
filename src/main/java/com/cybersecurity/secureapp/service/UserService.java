package com.cybersecurity.secureapp.service;

import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.cybersecurity.secureapp.exception.ApiException;
import com.cybersecurity.secureapp.model.Role;
import com.cybersecurity.secureapp.model.User;
import com.cybersecurity.secureapp.repository.UserRepository;

import org.springframework.http.HttpStatus;

@Service
public class UserService {

    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");

    private final UserRepository repo;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository repo, PasswordEncoder passwordEncoder) {
        this.repo = repo;
        this.passwordEncoder = passwordEncoder;
    }

    /** New accounts always get the USER role; nobody can register themselves as ADMIN. */
    public void register(String username, String rawPassword) {
        createUser(username, rawPassword, Role.USER);
    }

    public void createUser(String username, String rawPassword, Role role) {
        if (repo.existsByUsername(username)) {
            throw new ApiException(HttpStatus.CONFLICT, "Username is already taken");
        }
        // BCrypt adds a random salt and is deliberately slow, which makes stolen hashes hard to crack.
        repo.save(username, passwordEncoder.encode(rawPassword), role);
        AUDIT.info("event=user_created username={} role={}", username, role);
    }

    public Optional<User> findByUsername(String username) {
        return repo.findByUsername(username);
    }
}
