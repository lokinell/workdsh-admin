package com.techflag.workdsh.admin;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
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
        "workdsh.bootstrap.admin-password=ExtensionsFixture123!",
        "workdsh.extensions.timeout-ms=250"
})
@AutoConfigureMockMvc
@Import(ExtensionsControllerTest.HandlerConfiguration.class)
class ExtensionsControllerTest {
    @Autowired
    MockMvc mvc;
    @Autowired
    JdbcTemplate db;
    @Autowired
    AuthService auth;

    static final AtomicInteger WRITES = new AtomicInteger();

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

        @Bean
        ExtensionsController.Handler reportsCreate() {
            return new ExtensionsController.Handler() {
                public String plugin() { return "reports"; }
                public String operation() { return "create"; }
                public boolean isWrite() { return true; }
                public Object handle(AuthService.Actor actor, JsonNode body) {
                    return Map.of("created", WRITES.incrementAndGet(), "member", actor.id());
                }
            };
        }

        /** Reads organization-scoped rows only through the authenticated actor's organization. */
        @Bean
        ExtensionsController.Handler memberLookup(JdbcTemplate db) {
            return new ExtensionsController.Handler() {
                public String plugin() { return "directory"; }
                public String operation() { return "lookup"; }
                public Object handle(AuthService.Actor actor, JsonNode body) {
                    String target = body == null ? "" : body.path("targetId").asText("");
                    var rows = db.queryForList("select id from members where organization_id=? and id=?",
                            String.class, actor.organizationId(), target);
                    if (rows.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(
                            org.springframework.http.HttpStatus.NOT_FOUND, "Member not found");
                    return Map.of("id", rows.get(0), "organization", actor.organizationId());
                }
            };
        }

        @Bean
        ExtensionsController.Handler slowExport() {
            return new ExtensionsController.Handler() {
                public String plugin() { return "exports"; }
                public String operation() { return "build"; }
                public Object handle(AuthService.Actor actor, JsonNode body) {
                    try {
                        Thread.sleep(2_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return Map.of("done", true);
                }
            };
        }
    }

    private String token() throws Exception {
        return token("admin@extensions.test", "ExtensionsFixture123!");
    }

    private String token(String email, String password) throws Exception {
        var response = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return com.jayway.jsonpath.JsonPath.read(response, "$.token");
    }

    record Member(String id, String bearer) {}

    /** Creates a ready member inside the given organization. */
    private Member memberOf(String organizationId) throws Exception {
        String id = UUID.randomUUID().toString();
        String email = id + "@example.test";
        db.update("insert into members(id,organization_id,email,display_name,role,password_hash,must_change_password,active,revision) values (?,?,?,?,?,?,false,true,1)",
                id, organizationId, email, "Extension member", "MEMBER", auth.encode("ExtensionsFixture123!"));
        return new Member(id, "Bearer " + auth.login(email, "ExtensionsFixture123!").token());
    }

    private String organizationOf(String email) {
        return db.queryForObject("select organization_id from members where email=?", String.class, email);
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

    @Test
    void writeOperationsNeedAnIdempotencyKeyAndAReplayDoesNotApplyTwice() throws Exception {
        var bearer = "Bearer " + token();
        String key = "retry-" + UUID.randomUUID();
        mvc.perform(post("/api/extensions/reports/create").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
        int first = WRITES.get();
        var accepted = mvc.perform(post("/api/extensions/reports/create").header("Authorization", bearer)
                        .header("Idempotency-Key", key)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"A\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        org.junit.jupiter.api.Assertions.assertEquals(first + 1, WRITES.get());
        var replayed = mvc.perform(post("/api/extensions/reports/create").header("Authorization", bearer)
                        .header("Idempotency-Key", key)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"A\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        org.junit.jupiter.api.Assertions.assertEquals(accepted, replayed);
        org.junit.jupiter.api.Assertions.assertEquals(first + 1, WRITES.get());
        mvc.perform(post("/api/extensions/reports/create").header("Authorization", bearer)
                        .header("Idempotency-Key", key)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"B\"}"))
                .andExpect(status().isConflict());
        mvc.perform(post("/api/extensions/reports/create").header("Authorization", bearer)
                        .header("Idempotency-Key", "bad key with spaces")
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void clientAssertedIdentityIsRejected() throws Exception {
        var bearer = "Bearer " + token();
        for (String field : List.of("organizationId", "memberId", "actorId", "organization")) {
            mvc.perform(post("/api/extensions/reports/list").header("Authorization", bearer)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"" + field + "\":\"spoofed\"}"))
                    .andExpect(status().isBadRequest());
        }
    }

    @Test
    void readsDoNotAcceptBodiesAndHandlersCannotReadAnotherOrganization() throws Exception {
        var bearer = "Bearer " + token();
        mvc.perform(get("/api/extensions/reports/list").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"page\":1}"))
                .andExpect(status().isBadRequest());
        var foreignOrg = UUID.randomUUID().toString();
        db.update("insert into organizations(id,name) values (?,?)", foreignOrg, "Foreign org");
        var foreign = memberOf(foreignOrg);
        mvc.perform(post("/api/extensions/directory/lookup").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetId\":\"" + foreign.id() + "\"}"))
                .andExpect(status().isNotFound());
        mvc.perform(post("/api/extensions/directory/lookup").header("Authorization", foreign.bearer())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetId\":\"" + foreign.id() + "\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void revokedMembershipStopsTheExtensionTransport() throws Exception {
        var member = memberOf(organizationOf("admin@extensions.test"));
        mvc.perform(post("/api/extensions/reports/list").header("Authorization", member.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk());
        db.update("update members set active=false where id=?", member.id());
        mvc.perform(post("/api/extensions/reports/list").header("Authorization", member.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void slowHandlerIsCutOffAtTheDocumentedTimeout() throws Exception {
        var bearer = "Bearer " + token();
        mvc.perform(post("/api/extensions/exports/build").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isGatewayTimeout());
    }

    @Test
    void anOrganizationCanSwitchAPluginOffAndEveryOperationStops() throws Exception {
        var bearer = "Bearer " + token();
        String plugins = mvc.perform(get("/api/admin/extensions").header("Authorization", bearer))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(plugins.contains("\"plugin\":\"reports\""));
        assertTrue(plugins.contains("\"plugin\":\"exports\""));

        mvc.perform(patch("/api/admin/extensions/reports").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false,\"expectedRevision\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));
        mvc.perform(post("/api/extensions/reports/list").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/extensions/directory/lookup").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isNotFound());

        mvc.perform(patch("/api/admin/extensions/reports").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":true,\"expectedRevision\":0}"))
                .andExpect(status().isConflict());
        mvc.perform(patch("/api/admin/extensions/reports").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":true,\"expectedRevision\":1}"))
                .andExpect(status().isOk());
        mvc.perform(post("/api/extensions/reports/list").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk());

        var audits = mvc.perform(get("/api/admin/audit").header("Authorization", bearer)).andReturn().getResponse().getContentAsString();
        assertTrue(audits.contains("extension.plugin.disabled"));
        assertTrue(audits.contains("extension.plugin.enabled"));
    }

    @Test
    void extensionSwitchesAreAdminOnly() throws Exception {
        var member = memberOf(organizationOf("admin@extensions.test"));
        mvc.perform(get("/api/admin/extensions").header("Authorization", member.bearer())).andExpect(status().isForbidden());
        mvc.perform(patch("/api/admin/extensions/reports").header("Authorization", member.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false,\"expectedRevision\":0}"))
                .andExpect(status().isForbidden());
    }
}
