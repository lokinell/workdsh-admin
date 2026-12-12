package com.techflag.workdsh.admin;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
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
        "spring.datasource.url=jdbc:h2:mem:desktop-devices;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "workdsh.bootstrap.admin-email=devices-owner@example.test",
        "workdsh.bootstrap.admin-password=DesktopFixturePassword123!",
        "workdsh.secrets.service-key=desktop-service-fixture-000000000000"
})
@AutoConfigureMockMvc
class DesktopDevicesTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate db;
    @Autowired AuthService auth;

    record Account(String id, String org, String bearer) {}

    Account owner() {
        var login = auth.login("devices-owner@example.test", "DesktopFixturePassword123!");
        return new Account(login.member().id(), login.member().organizationId(), "Bearer " + login.token());
    }

    Account member(String org) {
        String id = UUID.randomUUID().toString(), email = id + "@example.test";
        db.update("insert into members values(?,?,?,?,?,?,?,true,1)", id, org, email, "Device member",
                "MEMBER", auth.encode("DesktopFixturePassword123!"), false);
        return new Account(id, org, "Bearer " + auth.login(email, "DesktopFixturePassword123!").token());
    }

    ObjectNode snapshot(String session, String device) {
        var entries = new ArrayList<Map<String, Object>>();
        entries.add(Map.of("seq", 0, "recordId", "record-0", "role", "user", "text", "Visible question"));
        return json.valueToTree(Map.of("version", 1, "deviceId", device, "sessionId", session,
                "revision", 1, "requestId", "request-1", "entries", entries));
    }

    void ingest(Account account, String session, String device, int code) throws Exception {
        int status = mvc.perform(post("/api/member/visible-sessions").header("Authorization", account.bearer())
                .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsBytes(snapshot(session, device))))
                .andReturn().getResponse().getStatus();
        assertEquals(code, status);
    }

    String devices(Account account, int code) throws Exception {
        var response = mvc.perform(get("/api/admin/devices").header("Authorization", account.bearer())).andReturn().getResponse();
        assertEquals(code, response.getStatus());
        return response.getContentAsString();
    }

    @Test
    void registrationNamingAndRevocationAreAdminScopedAndAudited() throws Exception {
        var o = owner();
        var a = member(o.org());
        String session = "session-" + UUID.randomUUID();
        ingest(a, session, "device-A", 200);
        ingest(a, session, "device-A", 200); // a retried request must not register a second device

        assertTrue(devices(o, 200).contains("\"deviceId\":\"device-A\""));
        assertEquals(1, db.queryForObject("select count(*) from member_desktop_devices where member_id=?", Integer.class, a.id()));
        assertTrue(db.queryForObject("select last_seen_at from member_desktop_devices where member_id=?", Long.class, a.id()) > 0);
        devices(a, 403);

        var renamed = mvc.perform(patch("/api/admin/devices/" + a.id() + "/device-A").header("Authorization", o.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"Work laptop\"}")).andReturn().getResponse();
        assertEquals(200, renamed.getStatus());
        assertTrue(renamed.getContentAsString().contains("\"name\":\"Work laptop\""));
        assertEquals(1, db.queryForObject("select count(*) from audit_events where action='device.renamed' and organization_id=?", Integer.class, o.org()));
        assertEquals(400, mvc.perform(patch("/api/admin/devices/" + a.id() + "/device-A").header("Authorization", o.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"\"}")).andReturn().getResponse().getStatus());
        assertEquals(404, mvc.perform(patch("/api/admin/devices/" + a.id() + "/device-missing").header("Authorization", o.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"Ghost\"}")).andReturn().getResponse().getStatus());

        var revoked = mvc.perform(post("/api/admin/devices/" + a.id() + "/device-A/revoke").header("Authorization", o.bearer()))
                .andReturn().getResponse();
        assertEquals(200, revoked.getStatus());
        assertTrue(revoked.getContentAsString().contains("\"revoked\":true"));
        assertEquals(1, db.queryForObject("select count(*) from audit_events where action='device.revoked' and organization_id=?", Integer.class, o.org()));

        ingest(a, session, "device-A", 403); // the revoked device cannot even append to an existing session
        ingest(a, "session-" + UUID.randomUUID(), "device-A", 403); // nor start a new one
        assertEquals(403, mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/member/visible-sessions")
                .header("Authorization", a.bearer()).param("sessionId", session).param("deviceId", "device-A")).andReturn().getResponse().getStatus());
        assertEquals(403, mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete("/api/member/visible-sessions")
                .header("Authorization", a.bearer()).param("sessionId", session).param("deviceId", "device-A")).andReturn().getResponse().getStatus());
        assertEquals(1, db.queryForObject("select count(*) from member_desktop_body_sessions where member_id=?", Integer.class, a.id()));
        ingest(a, "session-" + UUID.randomUUID(), "device-B", 200); // other devices are unaffected
    }

    @Test
    void offboardingRevokesEveryDeviceThroughBothAdminAndScim() throws Exception {
        var o = owner();
        var a = member(o.org());
        ingest(a, "session-" + UUID.randomUUID(), "device-A", 200);

        String revision = db.queryForObject("select revision from members where id=?", String.class, a.id());
        var disabled = mvc.perform(patch("/api/admin/members/" + a.id()).header("Authorization", o.bearer())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"expectedRevision\":" + revision + ",\"active\":false}")).andReturn().getResponse();
        assertEquals(200, disabled.getStatus());
        assertEquals(1, db.queryForObject("select count(*) from member_desktop_devices where member_id=? and revoked_at<>0", Integer.class, a.id()));

        var scim = member(o.org());
        ingest(scim, "session-" + UUID.randomUUID(), "device-C", 200);
        db.update("insert into organization_identity_providers(organization_id,issuer,client_id,client_secret,scim_token_hash,group_role_mappings,revision) values (?,?,?,?,?,?,1)",
                o.org(), "https://idp.example.test", "client", "secret", OidcLogin.sha256("DesktopFixturePassword123!"), "{}");
        var deactivated = mvc.perform(patch("/scim/v2/Users/" + scim.id())
                .header("Authorization", "Bearer DesktopFixturePassword123!")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":false}]}"))
                .andReturn().getResponse();
        assertEquals(200, deactivated.getStatus());
        assertEquals(1, db.queryForObject("select count(*) from member_desktop_devices where member_id=? and revoked_at<>0", Integer.class, scim.id()));
    }
}
