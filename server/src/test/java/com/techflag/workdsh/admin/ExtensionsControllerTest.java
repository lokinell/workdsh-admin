package com.techflag.workdsh.admin;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:extensions;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "workdsh.bootstrap.admin-email=admin@extensions.test",
        "workdsh.bootstrap.admin-password=ExtensionsFixture123!"
})
@AutoConfigureMockMvc
@Import(ExtensionsControllerTest.HandlerConfiguration.class)
class ExtensionsControllerTest {
    @Autowired
    MockMvc mvc;
    @Autowired
    JdbcTemplate db;

    @TestConfiguration
    static class HandlerConfiguration {
        @Bean
        ExtensionsController.Handler reportsList() {
            return new ExtensionsController.Handler() {
                public String plugin() { return "reports"; }
                public String operation() { return "list"; }
                public Object handle(AuthService.Actor actor, JsonNode body) {
                    return Map.of("items", List.of(), "member", actor.id());
                }
            };
        }
    }

    private String token() throws Exception {
        var response = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"admin@extensions.test\",\"password\":\"ExtensionsFixture123!\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return com.jayway.jsonpath.JsonPath.read(response, "$.token");
    }

    @Test
    void requiresMemberLoginAndRejectsUnknownOrMalformedOperations() throws Exception {
        mvc.perform(get("/api/extensions/reports/list")).andExpect(status().isUnauthorized());
        var bearer = "Bearer " + token();
        mvc.perform(get("/api/extensions/Reports/list").header("Authorization", bearer)).andExpect(status().isBadRequest());
        mvc.perform(get("/api/extensions/reports/missing").header("Authorization", bearer)).andExpect(status().isNotFound());
    }

    @Test
    void dispatchesRegisteredOperationAndAuditsTheRealMember() throws Exception {
        var bearer = "Bearer " + token();
        mvc.perform(post("/api/extensions/reports/list").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"page\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").isArray())
                .andExpect(jsonPath("$.member").isNotEmpty());
        Integer audited = db.queryForObject(
                "select count(*) from audit_events where action='extension.reports.list'", Integer.class);
        org.junit.jupiter.api.Assertions.assertEquals(1, audited);
    }
}
