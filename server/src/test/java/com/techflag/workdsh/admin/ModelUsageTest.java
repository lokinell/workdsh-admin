package com.techflag.workdsh.admin;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:model-usage;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "workdsh.bootstrap.admin-email=usage-owner@example.test",
        "workdsh.bootstrap.admin-password={{SECRET_8sk2nqvd}}",
        "workdsh.secrets.encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
})
@AutoConfigureMockMvc
class ModelUsageTest {
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate db;
    @Autowired AuthService auth;
    @Autowired ModelUsage usage;
    @Autowired ObjectMapper json;

    private AuthService.Actor owner() {
        return auth.actor("Bearer " + auth.login("usage-owner@example.test", "{{SECRET_8sk2nqvd}}").token());
    }

    private static String project() { return "p-" + UUID.randomUUID(); }

    @Test
    void memberUsageSeesOnlyOwnRowsAndKeepsUnknownMetricsUnknown() throws Exception {
        var owner = owner();
        String org = owner.organizationId();
        String mine = memberOf(org);
        String other = memberOf(org);
        var actor = new AuthService.Actor(mine, org, mine + "@example.test", "Cost owner", "MEMBER", false);
        String key = "member-" + UUID.randomUUID();
        assertEquals(mine, usage.caller(org, mine, key).memberId());
        usage.record(org, usage.caller(org, mine, key), "company", "m", "openai-completions", "req-" + UUID.randomUUID(),
                json.valueToTree(Map.of("total_tokens", 7)));
        usage.record(org, usage.caller(org, mine, key), "company", "m", "openai-completions", "req-" + UUID.randomUUID(), null);
        usage.record(org, usage.caller(org, other, key), "company", "m", "openai-completions", "req-" + UUID.randomUUID(),
                json.valueToTree(Map.of("total_tokens", 99)));
        var view = usage.member(actor);
        assertEquals(2, view.requests());
        assertEquals(7L, view.tokens());
        assertEquals(1, view.unknownTokenRequests());

        db.update("insert into model_usage_quotas(organization_id,scope,scope_id,token_limit,request_limit,revision) values (?,?,?,?,?,2)",
                org, "MEMBER", mine, 100L, 10L);
        var quota = usage.member(actor);
        assertEquals("MEMBER", quota.quotaScope());
        assertEquals(100L, quota.tokenLimit());

        String token = auth.login(mine + "@example.test", "{{SECRET_8sk2nqvd}}").token();
        var body = mvc.perform(get("/api/member/model-usage").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(2, (Integer) com.jayway.jsonpath.JsonPath.read(body, "$.requests"));
        mvc.perform(get("/api/admin/model-usage").header("Authorization", "Bearer " + token)).andExpect(status().isForbidden());
    }

    private String memberOf(String org) {
        String id = UUID.randomUUID().toString();
        db.update("insert into members(id,organization_id,email,display_name,role,password_hash,must_change_password,active,revision) values (?,?,?,?,?,?,false,true,1)",
                id, org, id + "@example.test", "Cost owner", "MEMBER", auth.encode("{{SECRET_8sk2nqvd}}"));
        return id;
    }

    @Test
    void usageIsAttributedToMemberAndProjectAndReplaysAreNotBilledTwice() {
        var actor = owner();
        String org = actor.organizationId();
        String member = memberOf(org);
        String project = project();
        var caller = usage.caller(org, member, project);
        assertEquals(member, caller.memberId());

        var reported = json.valueToTree(Map.of("prompt_tokens", 10, "completion_tokens", 5, "total_tokens", 15));
        String replay = "req-" + UUID.randomUUID();
        assertTrue(usage.record(org, caller, "company", "deepseek-flash", "openai-completions", replay, reported));
        assertFalse(usage.record(org, caller, "company", "deepseek-flash", "openai-completions", replay, reported));
        assertTrue(usage.record(org, caller, "company", "deepseek-flash", "openai-completions", "req-" + UUID.randomUUID(), null));

        var summary = usage.summary(actor);
        var memberRow = summary.stream().filter(row -> "MEMBER".equals(row.scope()) && member.equals(row.scopeId())).findFirst().orElseThrow();
        assertEquals(member, memberRow.scopeId());
        assertEquals(2, memberRow.requests());
        assertEquals(15L, memberRow.tokens());
        assertEquals(1L, memberRow.unknownTokenRequests());
        var projectRow = summary.stream().filter(row -> "PROJECT".equals(row.scope()) && project.equals(row.scopeId())).findFirst().orElseThrow();
        assertEquals(2, projectRow.requests());
    }

    @Test
    void unknownMetricsAreNeverReportedAsZeroAndCrossOrgCallsAreRefused() {
        var actor = owner();
        String member = memberOf(actor.organizationId());
        String project = project();
        var caller = usage.caller(actor.organizationId(), member, project);
        usage.record(actor.organizationId(), caller, "company", "m", "openai-completions", "req-" + UUID.randomUUID(), null);
        var row = usage.summary(actor).stream()
                .filter(r -> "MEMBER".equals(r.scope()) && member.equals(r.scopeId())).findFirst().orElseThrow();
        assertNull(row.tokens(), "a request with no upstream usage must be unknown, not zero");
        assertEquals(1, row.requests());

        String foreignOrg = UUID.randomUUID().toString();
        db.update("insert into organizations(id,name) values (?,?)", foreignOrg, "Foreign");
        assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> usage.caller(foreignOrg, member, project));
        assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> usage.caller(actor.organizationId(), member, "bad project / with spaces"));
    }

    @Test
    void exhaustedBudgetsRejectBeforeTheSupplierCallAndAreAudited() throws Exception {
        var actor = owner();
        String org = actor.organizationId();
        String member = memberOf(org);
        String project = project();
        var caller = usage.caller(org, member, project);
        usage.record(org, caller, "company", "m", "openai-completions", "req-" + UUID.randomUUID(),
                json.valueToTree(Map.of("total_tokens", 40)));
        usage.replace(actor, List.of(new ModelUsage.Quota("PROJECT", project, 30L, 100L, 0)));
        var rejected = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> usage.enforce(org, caller));
        assertEquals(429, rejected.getStatusCode().value());
        assertEquals("Token budget exhausted", rejected.getReason());
        assertTrue(db.queryForObject("select count(*) from audit_events where action='model.quota.project.exceeded'", Integer.class) > 0);

        usage.replace(actor, List.of(new ModelUsage.Quota("MEMBER", member, null, 1L, 0)));
        assertEquals(429, assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> usage.enforce(org, usage.caller(org, member, project()))).getStatusCode().value());

        usage.replace(actor, List.of());
        assertDoesNotThrow(() -> usage.enforce(org, caller));
    }

    @Test
    void crossingEightyPercentOfABudgetIsAuditedOnce() {
        var actor = owner();
        String org = actor.organizationId();
        String member = memberOf(org);
        String project = project();
        var caller = usage.caller(org, member, project);
        usage.replace(actor, List.of(new ModelUsage.Quota("PROJECT", project, 100L, null, 0)));
        String warnings = "select count(*) from audit_events where action='model.quota.project.warning' and actor_id=?";
        usage.record(org, caller, "company", "m", "openai-completions", "req-" + UUID.randomUUID(),
                json.valueToTree(Map.of("total_tokens", 79)));
        assertEquals(0, db.queryForObject(warnings, Integer.class, member));
        usage.record(org, caller, "company", "m", "openai-completions", "req-" + UUID.randomUUID(),
                json.valueToTree(Map.of("total_tokens", 1)));
        assertEquals(1, db.queryForObject(warnings, Integer.class, member));
        usage.record(org, caller, "company", "m", "openai-completions", "req-" + UUID.randomUUID(),
                json.valueToTree(Map.of("total_tokens", 1)));
        assertEquals(1, db.queryForObject(warnings, Integer.class, member), "warning is raised once per quota, not per request");
    }

    @Test
    void adminSurfaceRequiresAdminRoleAndExportsCsv() throws Exception {
        var actor = owner();
        String bearer = "Bearer " + auth.login("usage-owner@example.test", "{{SECRET_8sk2nqvd}}").token();
        String member = memberOf(actor.organizationId());
        String memberBearer = "Bearer " + auth.login(
                db.queryForObject("select email from members where id=?", String.class, member), "{{SECRET_8sk2nqvd}}").token();
        usage.record(actor.organizationId(), usage.caller(actor.organizationId(), member, project()),
                "company", "deepseek-flash", "openai-completions", "req-" + UUID.randomUUID(),
                json.valueToTree(Map.of("total_tokens", 7)));

        mvc.perform(get("/api/admin/model-usage").header("Authorization", bearer))
                .andExpect(status().isOk()).andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$[0].requests").exists());
        usage.replace(actor, List.of(new ModelUsage.Quota("MEMBER", member, 1000L, 100L, 0)));
        mvc.perform(get("/api/admin/model-usage/quotas").header("Authorization", bearer))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.quotas[0].scope").value("MEMBER"));
        mvc.perform(put("/api/admin/model-usage/quotas").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"quotas\":[]}"))
                .andExpect(status().isOk());
        mvc.perform(get("/api/admin/model-usage").header("Authorization", memberBearer)).andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/model-usage").header("Authorization", memberBearer)).andExpect(status().isForbidden());

        var csv = mvc.perform(get("/api/admin/model-usage/export").header("Authorization", bearer))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(csv.startsWith("occurred_at,member_id,project,provider,model,protocol,prompt_tokens,completion_tokens,total_tokens,metric_source"));
        assertTrue(csv.contains("req") == false);
        assertTrue(csv.contains("deepseek-flash"));
    }
}
