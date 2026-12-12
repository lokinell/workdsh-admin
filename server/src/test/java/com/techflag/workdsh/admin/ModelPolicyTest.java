package com.techflag.workdsh.admin;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:model-policy;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "workdsh.bootstrap.admin-email=policy-owner@example.test",
        "workdsh.bootstrap.admin-password=PolicyFixturePassword123",
        "workdsh.secrets.encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
})
@AutoConfigureMockMvc
class ModelPolicyTest {
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate db;
    @Autowired AuthService auth;
    @Autowired ModelGateway gateway;
    @Autowired ModelProvidersController providers;

    private static final String KEY = "policy-test-access-key-with-32-characters";

    @BeforeEach
    void reset() { db.update("delete from organization_model_policies"); }

    private String owner() { return "Bearer " + auth.login("policy-owner@example.test", "PolicyFixturePassword123").token(); }

    private void publish(String bearer, String body, int expected) throws Exception {
        mvc.perform(put("/api/admin/organization/model-policy").header("Authorization", bearer)
                .contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().is(expected));
    }

    @Test
    void policyIsMemberVisibleAdminOnlyAndRevisionChecked() throws Exception {
        String bearer = owner();
        publish(bearer, "{\"enabled\":true,\"allowedModels\":[\"deepseek-flash\"],\"revision\":0}", 200);
        var member = mvc.perform(get("/api/member/model-policy").header("Authorization", bearer))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(member.contains("\"enforced\":true"));
        assertTrue(member.contains("deepseek-flash"));
        publish(bearer, "{\"enabled\":false,\"allowedModels\":[],\"revision\":99}", 409);
        publish(bearer, "{\"enabled\":true,\"allowedModels\":[],\"revision\":1}", 400);
        publish(bearer, "{\"enabled\":true,\"allowedModels\":[\"a/b\",\"a/b\"],\"revision\":1}", 400);

        String id = UUID.randomUUID().toString();
        db.update("insert into members(id,organization_id,email,display_name,role,password_hash,must_change_password,active,revision) values (?,?,?,?,?,?,false,true,1)",
                id, auth.actor(bearer).organizationId(), "plain-policy@example.test", "Plain", "MEMBER",
                auth.encode("PolicyFixturePassword123"));
        String plain = "Bearer " + auth.login("plain-policy@example.test", "PolicyFixturePassword123").token();
        publish(plain, "{\"enabled\":false,\"allowedModels\":[],\"revision\":1}", 403);
    }

    @Test
    void gatewayCatalogAndForwardApplyTheAllowList() throws Exception {
        String bearer = owner();
        providers.update(bearer, new ModelProviders.Update(0, List.of(new ModelProviders.Provider("company", "Company",
                "https://api.deepseek.com", "openai-completions", true,
                List.of(new ModelProviders.Model("deepseek-flash", "Flash", null, null, false),
                        new ModelProviders.Model("other-model", "Other", null, null, false)), false, "supplier-secret-fixture")), KEY));
        gateway.update(bearer, new ModelGateway.Update(KEY));
        publish(bearer, "{\"enabled\":true,\"allowedModels\":[\"deepseek-flash\"],\"revision\":0}", 200);

        String catalog = gateway.catalog("Bearer " + KEY, null).toString();
        assertTrue(catalog.contains("deepseek-flash"));
        assertFalse(catalog.contains("other-model"));
        var request = new MockHttpServletRequest();
        request.setRequestURI("/api/model-gateway/v1/chat/completions");
        assertEquals(403, assertThrows(ResponseStatusException.class,
                () -> gateway.forward(request, "Bearer " + KEY, null, null, null, null, "{\"model\":\"other-model\"}".getBytes()))
                .getStatusCode().value());
    }
}
