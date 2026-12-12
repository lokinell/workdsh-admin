package com.techflag.workdsh.admin;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:sso-scim;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "workdsh.bootstrap.admin-email=owner@sso.test",
        "workdsh.bootstrap.admin-password={{SECRET_9dqe8fpy}}",
        "workdsh.secrets.encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
})
@AutoConfigureMockMvc
class OidcScimTest {
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate db;
    @Autowired AuthService auth;
    @Autowired ObjectMapper json;

    static HttpServer idp;
    static RSAKey key;
    static String issuer;
    static volatile String nonceForToken;
    static volatile String emailForToken = "worker@sso.test";
    static volatile boolean verifiedEmail = true;

    @BeforeAll
    static void startIdp() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("test-key").generate();
        idp = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + idp.getAddress().getPort();
        idp.createContext("/.well-known/openid-configuration", exchange -> {
            byte[] body = ("{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\"" + issuer
                    + "/authorize\",\"token_endpoint\":\"" + issuer + "/token\",\"jwks_uri\":\"" + issuer + "/jwks\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        idp.createContext("/jwks", exchange -> {
            byte[] body = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        idp.createContext("/token", exchange -> {
            try {
            var claims = new JWTClaimsSet.Builder()
                    .issuer(issuer).audience("workdsh-admin").subject("idp-subject")
                    .claim("email", emailForToken)
                    .claim("email_verified", verifiedEmail)
                    .claim("groups", List.of("workdsh-admins", "workdsh-staff"))
                    .claim("nonce", nonceForToken)
                    .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                    .issueTime(new Date()).build();
            var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test-key")
                    .type(JOSEObjectType.JWT).build(), claims);
            jwt.sign(new RSASSASigner(key));
            byte[] body = ("{\"id_token\":\"" + jwt.serialize() + "\",\"access_token\":\"at\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
            } catch (Exception e) {
                exchange.sendResponseHeaders(500, -1);
                exchange.close();
            }
        });
        idp.start();
    }

    @AfterAll
    static void stopIdp() { if (idp != null) idp.stop(0); }

    private String adminBearer;
    private String org;

    @BeforeEach
    void configure() throws Exception {
        adminBearer = "Bearer " + auth.login("owner@sso.test", "{{SECRET_9dqe8fpy}}").token();
        org = auth.actor(adminBearer).organizationId();
        db.update("delete from organization_identity_providers where organization_id=?", org);
        db.update("delete from oidc_login_states where organization_id=?", org);
    }

    private void provider(String issuerValue, String mappingsJson) throws Exception {
        mvc.perform(put("/api/admin/organization/sso").header("Authorization", adminBearer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"issuer\":\"" + issuerValue + "\",\"clientId\":\"workdsh-admin\","
                                + "\"clientSecret\":\"{{SECRET_f6rt2mvk}}\",\"groupRoleMappings\":" + mappingsJson + "}"))
                .andExpect(status().isOk());
    }

    private String stateFromStart() throws Exception {
        var response = mvc.perform(get("/api/auth/oidc/" + org + "/start")).andExpect(status().isFound()).andReturn().getResponse();
        String location = response.getHeader("Location");
        assertNotNull(location);
        assertTrue(location.startsWith(issuer + "/authorize?"));
        assertTrue(location.contains("code_challenge") == false);
        String state = java.net.URLDecoder.decode(location.split("state=")[1].split("&")[0], StandardCharsets.UTF_8);
        nonceForToken = java.net.URLDecoder.decode(location.split("nonce=")[1], StandardCharsets.UTF_8);
        return state;
    }

    private String member(String email, boolean mustChange) {
        String id = UUID.randomUUID().toString();
        db.update("insert into members(id,organization_id,email,display_name,role,password_hash,must_change_password,active,revision) values (?,?,?,?,?,?,?,true,1)",
                id, org, email, "SSO worker", "MEMBER", auth.encode("{{SECRET_9dqe8fpy}}"), mustChange);
        return id;
    }

    @Test
    void ssoLoginResolvesTheMemberFromTheVerifiedIdTokenAndConsumesTheState() throws Exception {
        provider(issuer, "{\"workdsh-admins\":\"ADMIN\",\"workdsh-staff\":\"MEMBER\"}");
        emailForToken = "sso-" + UUID.randomUUID() + "@sso.test";
        String memberId = member(emailForToken, true);
        String state = stateFromStart();
        var login = mvc.perform(post("/api/auth/oidc/" + org + "/callback").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"code-1\",\"state\":\"" + state + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse();
        assertTrue(login.getHeader("Set-Cookie").contains("HttpOnly"));
        assertEquals("ADMIN", db.queryForObject("select role from members where id=?", String.class, memberId));
        assertEquals(false, db.queryForObject("select must_change_password from members where id=?", Boolean.class, memberId));
        assertTrue(db.queryForObject("select count(*) from audit_events where action='member.sso.login'", Integer.class) > 0);
        mvc.perform(post("/api/auth/oidc/" + org + "/callback").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"code-1\",\"state\":\"" + state + "\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void unverifiedEmailUnknownMemberAndForeignIssuerAreRefused() throws Exception {
        provider(issuer, "{}");
        emailForToken = "nobody@sso.test";
        String state = stateFromStart();
        mvc.perform(post("/api/auth/oidc/" + org + "/callback").contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"c\",\"state\":\"" + state + "\"}")).andExpect(status().isUnauthorized());

        emailForToken = "unverified-" + UUID.randomUUID() + "@sso.test";
        member(emailForToken, false);
        verifiedEmail = false;
        String unverified = stateFromStart();
        mvc.perform(post("/api/auth/oidc/" + org + "/callback").contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"c\",\"state\":\"" + unverified + "\"}")).andExpect(status().isUnauthorized());
        verifiedEmail = true;

        // A token issued for a different client is an audience mismatch.
        provider(issuer, "{}");
        String state2 = stateFromStart();
        db.update("update organization_identity_providers set client_id='other-client' where organization_id=?", org);
        mvc.perform(post("/api/auth/oidc/" + org + "/callback").contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"c\",\"state\":\"" + state2 + "\"}")).andExpect(status().isUnauthorized());
    }

    @Test
    void ssoConfigurationIsOwnerOnlyAndRejectsCleartextIssuers() throws Exception {
        String memberId = member("plain@sso.test", false);
        String memberBearer = "Bearer " + auth.login("plain@sso.test", "{{SECRET_9dqe8fpy}}").token();
        mvc.perform(get("/api/admin/organization/sso").header("Authorization", memberBearer)).andExpect(status().isForbidden());
        mvc.perform(put("/api/admin/organization/sso").header("Authorization", adminBearer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"issuer\":\"http://evil.example.com\",\"clientId\":\"x\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(put("/api/admin/organization/sso").header("Authorization", adminBearer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"issuer\":\"https://idp.example.com?a=1\",\"clientId\":\"x\"}"))
                .andExpect(status().isBadRequest());
        assertNotNull(memberId);
    }

    @Test
    void scimTokenProvisionsAndDeactivatingRevokesEverySession() throws Exception {
        provider(issuer, "{}");
        var rotated = mvc.perform(post("/api/admin/organization/sso/scim-token").header("Authorization", adminBearer))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String scim = "Bearer " + com.jayway.jsonpath.JsonPath.read(rotated, "$.token");

        mvc.perform(get("/scim/v2/Users")).andExpect(status().isUnauthorized());
        mvc.perform(get("/scim/v2/Users").header("Authorization", "Bearer wrong-token")).andExpect(status().isUnauthorized());

        String created = mvc.perform(post("/scim/v2/Users").header("Authorization", scim)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],"
                                + "\"userName\":\"provisioned@sso.test\",\"displayName\":\"Provisioned\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        String userId = com.jayway.jsonpath.JsonPath.read(created, "$.id");
        String temporary = com.jayway.jsonpath.JsonPath.read(created, "$.temporaryPassword");
        assertNotNull(temporary);

        mvc.perform(post("/scim/v2/Users").header("Authorization", scim)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"userName\":\"outsider@other.example\"}"))
                .andExpect(status().isBadRequest());

        String memberBearer = "Bearer " + auth.login("provisioned@sso.test", temporary).token();
        mvc.perform(get("/api/auth/me").header("Authorization", memberBearer)).andExpect(status().isOk());
        long now = System.currentTimeMillis();
        db.update("insert into member_desktop_devices(organization_id,member_id,device_id,name,created_at,last_seen_at,revoked_at) values (?,?,?,'Leaver laptop',?,?,0)",
                org, userId, "leaver-device", now, now);

        mvc.perform(patch("/scim/v2/Users/" + userId).header("Authorization", scim)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":false}]}"))
                .andExpect(status().isOk());
        mvc.perform(get("/api/auth/me").header("Authorization", memberBearer)).andExpect(status().isUnauthorized());
        assertEquals(0, db.queryForObject("select count(*) from auth_sessions where member_id=?", Integer.class, userId));
        assertTrue(db.queryForObject("select count(*) from member_desktop_devices where member_id=? and revoked_at>0", Integer.class, userId) == 1);
        assertTrue(db.queryForObject("select count(*) from audit_events where action='member.scim.deactivated'", Integer.class) > 0);

        var listed = mvc.perform(get("/scim/v2/Users").header("Authorization", scim)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertTrue(com.jayway.jsonpath.JsonPath.read(listed, "$.Resources.length()") instanceof Integer);
        var filtered = mvc.perform(get("/scim/v2/Users").param("filter", "userName eq \"provisioned@sso.test\"")
                        .header("Authorization", scim))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertEquals(1, (Integer) com.jayway.jsonpath.JsonPath.read(filtered, "$.totalResults"));
        mvc.perform(get("/scim/v2/Groups").header("Authorization", scim)).andExpect(status().isOk());
    }

    @Test
    void desktopSsoRedirectsToTheLoopbackAndExchangesAOneTimeHandoff() throws Exception {
        provider(issuer, "{}");
        emailForToken = "desktop-" + UUID.randomUUID() + "@sso.test";
        member(emailForToken, false);

        var start = mvc.perform(get("/api/auth/oidc/" + org + "/start").param("desktopRedirect", "http://127.0.0.1:45678/callback"))
                .andExpect(status().isFound()).andReturn().getResponse();
        String location = start.getHeader("Location");
        String redirect = java.net.URLDecoder.decode(location.replaceAll(".*[?&]redirect_uri=([^&]+).*", "$1"), StandardCharsets.UTF_8);
        assertEquals("http://127.0.0.1:18891/api/auth/oidc/" + org + "/callback", redirect);
        String state = java.net.URLDecoder.decode(location.split("state=")[1].split("&")[0], StandardCharsets.UTF_8);
        nonceForToken = java.net.URLDecoder.decode(location.split("nonce=")[1].split("&")[0], StandardCharsets.UTF_8);

        var callback = mvc.perform(get("/api/auth/oidc/" + org + "/callback").param("code", "code-desktop").param("state", state))
                .andExpect(status().isFound()).andReturn().getResponse();
        assertTrue(callback.getHeader("Set-Cookie").contains("HttpOnly"));
        String target = callback.getHeader("Location");
        assertTrue(target.startsWith("http://127.0.0.1:45678/callback?handoff="));
        String handoff = target.substring(target.indexOf("handoff=") + 8);

        var exchange = mvc.perform(post("/api/auth/oidc/" + org + "/handoff").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"handoff\":\"" + handoff + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String token = com.jayway.jsonpath.JsonPath.read(exchange, "$.token");
        mvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + token)).andExpect(status().isOk());

        // One-time only, and never valid for another organization.
        mvc.perform(post("/api/auth/oidc/" + org + "/handoff").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"handoff\":\"" + handoff + "\"}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/auth/oidc/" + UUID.randomUUID() + "/handoff").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"handoff\":\"" + handoff + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void desktopSsoRefusesNonLoopbackRedirectsAndExpiredHandoffs() throws Exception {
        provider(issuer, "{}");
        for (String redirect : List.of("https://127.0.0.1:45678/callback", "http://localhost:45678/callback",
                "http://127.0.0.1:45678/other", "http://127.0.0.1:80/callback", "http://127.0.0.1:45678/callback?x=1")) {
            mvc.perform(get("/api/auth/oidc/" + org + "/start").param("desktopRedirect", redirect))
                    .andExpect(status().isBadRequest());
        }
        member("expired-" + UUID.randomUUID() + "@sso.test", false);
        db.update("insert into oidc_login_handoffs(handoff_hash,organization_id,member_id,expires_at) values (?,?,?,?)",
                OidcLogin.sha256("expired-handoff-value-123456"), org, "member-x", System.currentTimeMillis() - 1);
        mvc.perform(post("/api/auth/oidc/" + org + "/handoff").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"handoff\":\"expired-handoff-value-123456\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void ssoStatusReportsTheSingleConfiguredOrganization() throws Exception {
        provider(issuer, "{}");
        var body = mvc.perform(get("/api/auth/sso")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertEquals(true, com.jayway.jsonpath.JsonPath.read(body, "$.available"));
        assertEquals(org, com.jayway.jsonpath.JsonPath.read(body, "$.organizationId"));
    }
}
