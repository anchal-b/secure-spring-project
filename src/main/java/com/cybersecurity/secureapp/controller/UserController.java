package com.cybersecurity.secureapp.controller;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cybersecurity.secureapp.dto.AuthDtos.UserResponse;
import com.cybersecurity.secureapp.exception.ApiException;
import com.cybersecurity.secureapp.model.User;
import com.cybersecurity.secureapp.service.UserService;

@RestController
@RequestMapping("/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    /**
     * Returns the caller's own profile. The username comes from the verified JWT, never from
     * the URL, so a user cannot change a parameter to read someone else's data (prevents IDOR).
     */
    @GetMapping("/me")
    public UserResponse me(Authentication auth) {
        return toResponse(lookup(auth.getName()));
    }

    /** Admin only (enforced in SecurityConfig): look up any user. */
    @GetMapping("/admin/{username}")
    public UserResponse getUser(@PathVariable String username) {
        return toResponse(lookup(username));
    }

    private User lookup(String username) {
        return userService.findByUsername(username)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "User not found"));
    }

    private static UserResponse toResponse(User u) {
        return new UserResponse(u.username(), u.role().name());
    }
}
