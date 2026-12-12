package com.techflag.workdsh.admin;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:organization-assets;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "workdsh.bootstrap.admin-email=assets-owner@example.test",
        "workdsh.bootstrap.admin-password=AssetsFixturePassword123",
        "workdsh.secrets.encryption-key=assets-fixture-encryption-key"
})
@AutoConfigureMockMvc
class OrganizationAssetsTest {
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate db;
    @Autowired AuthService auth;

    private static final String TEST_FIXTURE = "AssetsFixturePassword123";

    @BeforeEach
    void reset() {
        db.update("delete from organization_asset_revisions");
        db.update("delete from organization_assets");
    }

    private String login(String email) { return "Bearer " + auth.login(email, TEST_FIXTURE).token(); }

    private void member(String organizationId, String email) {
        db.update("insert into members(id,organization_id,email,display_name,role,password_hash,must_change_password,active,revision) values (?,?,?,?,?,?,false,true,1)",
                UUID.randomUUID().toString(), organizationId, email, email, "MEMBER", auth.encode(TEST_FIXTURE));
    }

    private String upload(String bearer, String name, String text) throws Exception {
        String body = "{\"name\":\"" + name + "\",\"mediaType\":\"text/plain\",\"base64\":\""
                + Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8)) + "\"}";
        return mvc.perform(post("/api/member/assets").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
    }

    @Test
    void membersShareAssetsInsideOneOrganizationOnly() throws Exception {
        String owner = login("assets-owner@example.test");
        String org = auth.actor(owner).organizationId();
        String created = upload(owner, "handbook.txt", "hello");
        String id = com.jayway.jsonpath.JsonPath.read(created, "$.id");
        member(org, "assets-peer@example.test");
        String peer = login("assets-peer@example.test");
        var listed = mvc.perform(get("/api/member/assets").header("Authorization", peer))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(1, (Integer) com.jayway.jsonpath.JsonPath.read(listed, "$.length()"));
        var content = mvc.perform(get("/api/member/assets/" + id).header("Authorization", peer))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(Base64.getEncoder().encodeToString("hello".getBytes(StandardCharsets.UTF_8)),
                com.jayway.jsonpath.JsonPath.read(content, "$.base64"));

        String foreignOrg = UUID.randomUUID().toString();
        db.update("insert into organizations(id,name) values (?,?)", foreignOrg, "Other");
        member(foreignOrg, "assets-foreign@example.test");
        String foreign = login("assets-foreign@example.test");
        mvc.perform(get("/api/member/assets").header("Authorization", foreign))
                .andExpect(status().isOk()).andExpect(result -> assertEquals("[]", result.getResponse().getContentAsString()));
        mvc.perform(get("/api/member/assets/" + id).header("Authorization", foreign)).andExpect(status().isNotFound());
        mvc.perform(delete("/api/member/assets/" + id).header("Authorization", foreign)).andExpect(status().isNotFound());
    }

    @Test
    void deleteNeedsTheUploaderOrAnAdminAndInvalidContentIsRefused() throws Exception {
        String owner = login("assets-owner@example.test");
        String org = auth.actor(owner).organizationId();
        String created = upload(owner, "policy.txt", "rules");
        String id = com.jayway.jsonpath.JsonPath.read(created, "$.id");
        member(org, "assets-deleter@example.test");
        String peer = login("assets-deleter@example.test");
        mvc.perform(delete("/api/member/assets/" + id).header("Authorization", peer)).andExpect(status().isForbidden());
        mvc.perform(delete("/api/member/assets/" + id).header("Authorization", owner)).andExpect(status().isOk());
        mvc.perform(get("/api/member/assets/" + id).header("Authorization", owner)).andExpect(status().isNotFound());

        for (String body : new String[] {
                "{\"name\":\"\",\"mediaType\":\"text/plain\",\"base64\":\"aGVsbG8=\"}",
                "{\"name\":\"x\",\"mediaType\":\"\",\"base64\":\"aGVsbG8=\"}",
                "{\"name\":\"x\",\"mediaType\":\"text/plain\",\"base64\":\"not base64!\"}",
                "{\"name\":\"x\",\"mediaType\":\"text/plain\",\"base64\":\"\"}"}) {
            mvc.perform(post("/api/member/assets").header("Authorization", owner)
                    .contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isBadRequest());
        }
    }

    @Test
    void replacingContentRequiresTheCurrentRevision() throws Exception {
        String owner = login("assets-owner@example.test");
        String created = upload(owner, "spec.txt", "v1");
        String id = com.jayway.jsonpath.JsonPath.read(created, "$.id");
        String body = "{\"id\":\"" + id + "\",\"expectedRevision\":1,\"name\":\"spec.txt\",\"mediaType\":\"text/plain\",\"base64\":\""
                + Base64.getEncoder().encodeToString("v2".getBytes(StandardCharsets.UTF_8)) + "\"}";
        var replaced = mvc.perform(post("/api/member/assets").header("Authorization", owner)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(2, (Integer) com.jayway.jsonpath.JsonPath.read(replaced, "$.revision"));
        var history = mvc.perform(get("/api/member/assets/" + id + "/revisions").header("Authorization", owner))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(2, (Integer) com.jayway.jsonpath.JsonPath.read(history, "$.length()"));
        assertEquals(2, (Integer) com.jayway.jsonpath.JsonPath.read(history, "$[0].revision"));
        assertEquals(1, (Integer) com.jayway.jsonpath.JsonPath.read(history, "$[1].revision"));
        var previous = mvc.perform(get("/api/member/assets/" + id + "/revisions/1").header("Authorization", owner))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(Base64.getEncoder().encodeToString("v1".getBytes(StandardCharsets.UTF_8)),
                com.jayway.jsonpath.JsonPath.read(previous, "$.base64"));

        String foreignOrg = UUID.randomUUID().toString();
        db.update("insert into organizations(id,name) values (?,?)", foreignOrg, "Other");
        member(foreignOrg, "assets-history-foreign@example.test");
        String foreign = login("assets-history-foreign@example.test");
        mvc.perform(get("/api/member/assets/" + id + "/revisions").header("Authorization", foreign)).andExpect(status().isNotFound());
        mvc.perform(get("/api/member/assets/" + id + "/revisions/1").header("Authorization", foreign)).andExpect(status().isNotFound());

        mvc.perform(post("/api/member/assets").header("Authorization", owner)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isConflict());
        mvc.perform(post("/api/member/assets").header("Authorization", owner)
                        .contentType(MediaType.APPLICATION_JSON).content(body.replace(id, UUID.randomUUID().toString())))
                .andExpect(status().isNotFound());
    }

    @Test
    void deactivatedMembersLoseAccessEvenWithALiveSession() throws Exception {
        String owner = login("assets-owner@example.test");
        String org = auth.actor(owner).organizationId();
        member(org, "assets-deactivated@example.test");
        String deactivated = login("assets-deactivated@example.test");
        mvc.perform(get("/api/member/assets").header("Authorization", deactivated)).andExpect(status().isOk());
        db.update("update members set active=false where email=?", "assets-deactivated@example.test");
        mvc.perform(get("/api/member/assets").header("Authorization", deactivated)).andExpect(status().isUnauthorized());
    }
}
