package com.techflag.workdsh.admin;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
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
        "spring.datasource.url=jdbc:h2:mem:audit-trail;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "workdsh.bootstrap.admin-email=audit-owner@example.test",
        "workdsh.bootstrap.admin-password=DesktopFixturePassword123!",
        "workdsh.secrets.service-key=desktop-service-fixture-000000000000"
})
@AutoConfigureMockMvc
class AuditTrailTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate db;
    @Autowired AuthService auth;
    @Autowired AuditLog log;
    @Autowired DlpPolicies dlp;

    record Account(String id, String org, String bearer) {}

    Account owner() {
        var login = auth.login("audit-owner@example.test", "DesktopFixturePassword123!");
        return new Account(login.member().id(), login.member().organizationId(), "Bearer " + login.token());
    }

    Account member(String org) {
        String id = UUID.randomUUID().toString(), email = id + "@example.test";
        db.update("insert into members values(?,?,?,?,?,?,?,true,1)", id, org, email, "Audit member",
                "MEMBER", auth.encode("DesktopFixturePassword123!"), false);
        return new Account(id, org, "Bearer " + auth.login(email, "DesktopFixturePassword123!").token());
    }

    Account freshOwner() {
        String org = UUID.randomUUID().toString(), id = UUID.randomUUID().toString(), email = id + "@example.test";
        db.update("insert into organizations(id,name) values (?,?)", org, "Audit org");
        db.update("insert into members values(?,?,?,?,?,?,?,true,1)", id, org, email, "Audit owner",
                "OWNER", auth.encode("DesktopFixturePassword123!"), false);
        return new Account(id, org, "Bearer " + auth.login(email, "DesktopFixturePassword123!").token());
    }

    String createMember(Account admin) throws Exception {
        var response = mvc.perform(post("/api/admin/members").header("Authorization", admin.bearer())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + UUID.randomUUID() + "@example.test\",\"displayName\":\"Created\",\"role\":\"MEMBER\"}"))
                .andReturn().getResponse();
        assertEquals(201, response.getStatus());
        return com.jayway.jsonpath.JsonPath.read(response.getContentAsString(), "$.member.id");
    }

    void putDlp(Account account, String body, int code) throws Exception {
        assertEquals(code, mvc.perform(put("/api/admin/dlp").header("Authorization", account.bearer())
                .contentType(MediaType.APPLICATION_JSON).content(body)).andReturn().getResponse().getStatus());
    }

    int ingest(Account account, String session, String text) throws Exception {
        var entries = new ArrayList<Map<String, Object>>();
        entries.add(Map.of("seq", 0, "recordId", "record-0", "role", "user", "text", text));
        return mvc.perform(post("/api/member/visible-sessions").header("Authorization", account.bearer())
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("version", 1, "deviceId", "device-A", "sessionId", session,
                        "revision", 1, "requestId", "request-1", "entries", entries))))
                .andReturn().getResponse().getStatus();
    }

    @Test
    void dlpPolicyRefusesTheWholeSnapshotAndStoresNothingButTheRefusal() throws Exception {
        var o = owner();
        var a = member(o.org());
        putDlp(a, "{\"terms\":[\"salary\"],\"retentionDays\":365,\"revision\":0}", 403);
        putDlp(o, "{\"terms\":[\"salary\"],\"retentionDays\":0,\"revision\":0}", 400);
        putDlp(o, "{\"terms\":[\"salary\",\"  \"],\"retentionDays\":365,\"revision\":0}", 400);
        putDlp(o, "{\"terms\":[\"salary\"],\"retentionDays\":90,\"revision\":0}", 200);

        String session = "session-" + UUID.randomUUID();
        assertEquals(400, ingest(a, session, "Our SALARY bands are confidential"));
        assertEquals(0, db.queryForObject("select count(*) from member_desktop_body_sessions where member_id=?", Integer.class, a.id()));
        assertEquals(0, db.queryForObject("select count(*) from member_desktop_body_records where member_id=?", Integer.class, a.id()));
        assertTrue(db.queryForObject("select count(*) from audit_events where action='session.dlp.blocked' and organization_id=?", Integer.class, o.org()) >= 1);

        var policy = mvc.perform(get("/api/admin/dlp").header("Authorization", o.bearer())).andReturn().getResponse();
        assertEquals(200, policy.getStatus());
        assertTrue(policy.getContentAsString().contains("\"retentionDays\":90"));
        assertFalse(policy.getContentAsString().contains("\"revision\":0"));

        putDlp(o, "{\"terms\":[\"salary\"],\"retentionDays\":90,\"revision\":0}", 409); // stale revision
        assertEquals(200, ingest(a, session, "Quarterly numbers are fine"));
    }

    @Test
    void chainVerifiesUntilALinkIsRewrittenOrRemoved() throws Exception {
        var o = freshOwner();
        createMember(o);
        createMember(o);
        assertTrue(log.verify(o.org()).intact());
        assertTrue(log.verify(o.org()).events() > 1);

        db.update("update audit_chain set action='forged' where organization_id=? and sequence=1", o.org());
        var forged = log.verify(o.org());
        assertFalse(forged.intact());
        assertEquals(1L, forged.brokenAt());

        db.update("delete from audit_chain where organization_id=? and sequence=1", o.org());
        assertEquals(2L, log.verify(o.org()).brokenAt());
    }

    @Test
    void pruneRemovesOldEvidenceAndTheChainStillVerifiesFromTheCheckpoint() throws Exception {
        var o = freshOwner();
        String first = createMember(o);
        createMember(o);
        long old = System.currentTimeMillis() - 400L * 24 * 3600 * 1000;
        db.update("update audit_events set occurred_at=? where organization_id=? and target_id=?", new java.sql.Timestamp(old), o.org(), first);
        db.update("update audit_chain set occurred_at=? where organization_id=? and target_id=?", old, o.org(), first);

        var outsider = member(o.org());
        assertEquals(403, mvc.perform(post("/api/admin/audit/prune").header("Authorization", outsider.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"before\":" + System.currentTimeMillis() + "}"))
                .andReturn().getResponse().getStatus());
        assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> log.prune(new AuthService.Actor(o.id(), o.org(), "m@example.test", "M", "OWNER", false), 0));

        var pruned = log.prune(new AuthService.Actor(o.id(), o.org(), "m@example.test", "M", "OWNER", false), old + 1000);
        assertEquals(old + 1000, pruned.before());
        assertEquals(0, db.queryForObject("select count(*) from audit_events where organization_id=? and target_id=?", Integer.class, o.org(), first));
        assertTrue(db.queryForObject("select count(*) from audit_retention_checkpoints where organization_id=?", Integer.class, o.org()) > 0);
        assertTrue(log.verify(o.org()).intact());
        assertTrue(db.queryForObject("select count(*) from audit_events where action='audit.retention.pruned' and organization_id=?", Integer.class, o.org()) > 0);
    }

    /** Scheduled cleanup posts no body: the organization policy window decides the cutoff. */
    @Test
    void pruneWithoutCutoffUsesThePolicyRetentionWindow() throws Exception {
        var o = freshOwner();
        String first = createMember(o);
        long twoDaysAgo = System.currentTimeMillis() - 2L * 24 * 3600 * 1000;
        db.update("update audit_events set occurred_at=? where organization_id=? and target_id=?", new java.sql.Timestamp(twoDaysAgo), o.org(), first);
        db.update("update audit_chain set occurred_at=? where organization_id=? and target_id=?", twoDaysAgo, o.org(), first);
        var policy = dlp.read(o.org());
        dlp.update(new AuthService.Actor(o.id(), o.org(), "owner@example.test", "M", "OWNER", false), new DlpPolicies.Policy(policy.terms(), 1, policy.revision()));

        var pruned = mvc.perform(post("/api/admin/audit/prune").header("Authorization", o.bearer())).andReturn().getResponse();
        assertEquals(200, pruned.getStatus());
        assertTrue(pruned.getContentAsString().contains("\"removed\":1"), pruned.getContentAsString());
        assertEquals(0, db.queryForObject("select count(*) from audit_events where organization_id=? and target_id=?", Integer.class, o.org(), first));
        assertTrue(log.verify(o.org()).intact());
    }

    @Test
    void exportIsACsvTheChainCanBeReplayedFrom() throws Exception {
        var o = owner();
        var exported = mvc.perform(get("/api/admin/audit/export").header("Authorization", o.bearer())).andReturn().getResponse();
        assertEquals(200, exported.getStatus());
        assertTrue(exported.getHeader("Content-Disposition").contains("audit-chain.csv"));
        String body = exported.getContentAsString();
        assertTrue(body.startsWith("sequence,occurred_at,actor_id,action,target_id,event_id,previous_hash,hash\n"));
        assertTrue(body.lines().count() > 1);
    }
}
