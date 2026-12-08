package com.cybersecurity.secureapp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * One test per security control, so each claim in the README is backed by a passing test.
 */
@SpringBootTest(properties = {
        "security.admin.password=AdminPass123",
        "security.login.max-attempts=3"
})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class SecurityControlsTest {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper json;

    private void register(String user, String pass) throws Exception {
        mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + user + "\",\"password\":\"" + pass + "\"}"))
            .andExpect(status().isCreated());
    }

    private String login(String user, String pass) throws Exception {
        String body = mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + user + "\",\"password\":\"" + pass + "\"}"))
            .andExpect(status().isOk())
            .andReturn().getResponse().getContentAsString();
        JsonNode node = json.readTree(body);
        return node.get("accessToken").asText();
    }

    @Test
    void passwordsAreStoredAsBcryptHashes() throws Exception {
        register("alice", "Str0ngPass");
        String stored = jdbc.queryForObject(
                "SELECT password_hash FROM users WHERE username = ?", String.class, "alice");
        assertThat(stored).startsWith("$2a$12$").doesNotContain("Str0ngPass");
    }

    @Test
    void loginReturnsJwtThatUnlocksOwnProfile() throws Exception {
        register("alice", "Str0ngPass");
        String token = login("alice", "Str0ngPass");
        mvc.perform(get("/users/me").header("Authorization", "Bearer " + token))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.username").value("alice"))
            .andExpect(jsonPath("$.role").value("USER"))
            .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    @Test
    void requestsWithoutTokenAreRejected() throws Exception {
        mvc.perform(get("/users/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void tamperedTokenIsRejected() throws Exception {
        register("alice", "Str0ngPass");
        String token = login("alice", "Str0ngPass");
        String tampered = token.substring(0, token.length() - 2) + "xx";
        mvc.perform(get("/users/me").header("Authorization", "Bearer " + tampered))
            .andExpect(status().isUnauthorized());
    }

    @Test
    void regularUserCannotReachAdminEndpoint() throws Exception {
        register("alice", "Str0ngPass");
        String token = login("alice", "Str0ngPass");
        mvc.perform(get("/users/admin/admin").header("Authorization", "Bearer " + token))
            .andExpect(status().isForbidden());
    }

    @Test
    void sqlInjectionPayloadIsTreatedAsPlainData() throws Exception {
        register("alice", "Str0ngPass");
        String adminToken = login("admin", "AdminPass123");
        mvc.perform(get("/users/admin/{u}", "' OR '1'='1").header("Authorization", "Bearer " + adminToken))
            .andExpect(status().isNotFound());
        mvc.perform(get("/users/admin/alice").header("Authorization", "Bearer " + adminToken))
            .andExpect(status().isOk());
    }

    @Test
    void weakPasswordAndBadUsernameAreRejected() throws Exception {
        mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"bob\",\"password\":\"password\"}"))
            .andExpect(status().isBadRequest());
        mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"bob'--\",\"password\":\"Str0ngPass\"}"))
            .andExpect(status().isBadRequest());
    }

    @Test
    void wrongPasswordAndUnknownUserGiveSameError() throws Exception {
        register("alice", "Str0ngPass");
        mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"alice\",\"password\":\"Wrong1234\"}"))
            .andExpect(status().isUnauthorized())
            .andExpect(jsonPath("$.error").value("Invalid username or password"));
        mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"nobody\",\"password\":\"Wrong1234\"}"))
            .andExpect(status().isUnauthorized())
            .andExpect(jsonPath("$.error").value("Invalid username or password"));
    }

    @Test
    void accountLocksAfterRepeatedFailures() throws Exception {
        register("alice", "Str0ngPass");
        for (int i = 0; i < 3; i++) {
            mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                    .content("{\"username\":\"alice\",\"password\":\"Wrong1234\"}"))
                .andExpect(status().isUnauthorized());
        }
        // Even the correct password is refused while the account is locked.
        mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"alice\",\"password\":\"Str0ngPass\"}"))
            .andExpect(status().isTooManyRequests());
    }

    @Test
    void vulnerableEndpointsAreNotLoadedByDefault() throws Exception {
        mvc.perform(get("/vulnerable/users/admin")).andExpect(status().isUnauthorized());
    }
}
