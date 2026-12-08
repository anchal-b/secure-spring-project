package com.cybersecurity.secureapp;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Proves the "before" version really is exploitable: the same SQL injection payload that the
 * secure API treats as plain data dumps every row from the vulnerable endpoint.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("vulnerable")
class VulnerableBaselineTest {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;

    @Test
    void sqlInjectionDumpsAllUsersOnVulnerableEndpoint() throws Exception {
        jdbc.update("INSERT INTO users(username, password_hash) VALUES ('alice', 'alicePlain1')");
        jdbc.update("INSERT INTO users(username, password_hash) VALUES ('bob', 'bobPlain1')");

        mvc.perform(get("/vulnerable/users/{u}", "' OR '1'='1"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.length()").value(2))
            .andExpect(jsonPath("$[0].PASSWORD_HASH").value("alicePlain1"));
    }
}
