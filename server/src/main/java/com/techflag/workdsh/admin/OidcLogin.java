package com.techflag.workdsh.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.server.ResponseStatusException;

/**
 * Organization-scoped OIDC authorization-code login.
 *
 * <p>The browser is never trusted to state who it is: the authorization code is
 * exchanged server-side, the {@code id_token} signature, issuer, audience,
 * nonce and expiry are verified against the organization's configured JWKS, and
 * only then is a member resolved from the verified email claim. Unknown
 * identities are refused rather than auto-provisioned.
 */
@Service
public class OidcLogin {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final AuthService auth;
    private final MemberController audit;
    private final MemberSecrets secrets;
    private final String adminOrigin;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public OidcLogin(JdbcTemplate db, ObjectMapper json, AuthService auth, MemberController audit, MemberSecrets secrets,
                     @Value("${workdsh.web.origin:http://127.0.0.1:18891}") String adminOrigin) {
        this.db = db;
        this.json = json;
        this.auth = auth;
        this.audit = audit;
        this.secrets = secrets;
        this.adminOrigin = httpsUrl(adminOrigin.replaceAll("/+$", ""));
    }

    public record ProviderView(String issuer, String clientId, String callbackUrl, boolean hasClientSecret,
                               boolean hasScimToken, Map<String, String> groupRoleMappings, long revision) {}

    public record ProviderInput(String issuer, String clientId, String clientSecret, String clientSecretAction,
                                Map<String, String> groupRoleMappings, Integer expectedRevision) {}

    public record Callback(String code, String state) {}

    public record Handoff(String handoff) {}

    /** A completed login plus the native redirect, when the flow was started for a desktop app. */
    public record Completed(Login login, String desktopRedirect, String handoff) {}

    public record Status(boolean available, String organizationId) {}

    record Stored(long revision, String issuer, String clientId, String secret, String scimHash,
                  Map<String, String> mappings) {}

    Stored stored(String organizationId) {
        return db.query("select revision,issuer,client_id,client_secret,scim_token_hash,group_role_mappings from organization_identity_providers where organization_id=?",
                (rs, n) -> {
                    try {
                        Map<String, String> mappings = json.readValue(rs.getString(6), new com.fasterxml.jackson.core.type.TypeReference<LinkedHashMap<String, String>>() {});
                        return new Stored(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), mappings);
                    } catch (Exception e) {
                        throw new IllegalStateException("Invalid identity provider configuration");
                    }
                }, organizationId).stream().findFirst().orElse(null);
    }

    public ProviderView view(String organizationId) {
        var stored = stored(organizationId);
        if (stored == null) return null;
        return new ProviderView(stored.issuer(), stored.clientId(), callback(organizationId), !stored.secret().isBlank(),
                stored.scimHash() != null && !stored.scimHash().isBlank(), stored.mappings(), stored.revision());
    }

    public static String callback(String organizationId) {
        return "/api/auth/oidc/" + organizationId + "/callback";
    }

    @Transactional
    public ProviderView update(AuthService.Actor actor, ProviderInput input) {
        auth.requireAdmin(actor);
        if (!actor.role().equals("OWNER")) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only the owner may configure SSO");
        }
        if (input == null || input.issuer() == null || input.clientId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Issuer and client ID are required");
        }
        String issuer = httpsUrl(input.issuer());
        if (input.clientId().isBlank() || input.clientId().length() > 256) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid client ID");
        }
        var current = stored(actor.organizationId());
        String secret = current == null ? "" : current.secret();
        if ("clear".equals(input.clientSecretAction())) {
            secret = "";
        } else if (input.clientSecret() != null && !input.clientSecret().isBlank()) {
            if (input.clientSecret().length() > 4096) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid client secret");
            secret = secrets(actor.organizationId(), true, input.clientSecret());
        } else if (current != null && !current.secret().isBlank()) {
            secret = current.secret();
        }
        Map<String, String> mappings = new LinkedHashMap<>();
        if (input.groupRoleMappings() != null) {
            for (var entry : input.groupRoleMappings().entrySet()) {
                if (entry.getKey() == null || entry.getKey().length() > 256 || !List.of("ADMIN", "MEMBER").contains(entry.getValue())) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Group mappings must target ADMIN or MEMBER");
                }
                mappings.put(entry.getKey(), entry.getValue());
            }
        }
        String scimToken = newScimToken();
        String scimHash = current != null && current.scimHash() != null && !current.scimHash().isBlank()
                ? current.scimHash() : sha256(scimToken);
        String mappingsJson = write(mappings);
        if (current == null) {
            db.update("insert into organization_identity_providers(organization_id,issuer,client_id,client_secret,scim_token_hash,group_role_mappings,revision) values (?,?,?,?,?,?,1)",
                    actor.organizationId(), issuer, input.clientId(), secret, scimHash, mappingsJson);
        } else {
            db.update("update organization_identity_providers set issuer=?,client_id=?,client_secret=?,group_role_mappings=?,revision=revision+1 where organization_id=? and revision=?",
                    issuer, input.clientId(), secret, mappingsJson, actor.organizationId(),
                    input.expectedRevision() == null ? current.revision() : input.expectedRevision());
        }
        audit.audit(actor, "organization.sso.updated", actor.organizationId());
        return view(actor.organizationId());
    }

    /** One-time SCIM bearer; only its hash is stored after the first rotation request. */
    public Map<String, String> rotateScimToken(AuthService.Actor actor) {
        auth.requireAdmin(actor);
        if (!actor.role().equals("OWNER")) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only the owner may rotate the SCIM token");
        if (stored(actor.organizationId()) == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Configure SSO first");
        String token = newScimToken();
        db.update("update organization_identity_providers set scim_token_hash=?,revision=revision+1 where organization_id=?",
                sha256(token), actor.organizationId());
        audit.audit(actor, "organization.sso.scim-token.rotated", actor.organizationId());
        return Map.of("token", token);
    }

    /** The single organization that has an identity provider, for a backend URL without org context. */
    public Status status() {
        var organizations = db.queryForList("select organization_id from organization_identity_providers", String.class);
        return organizations.size() == 1 ? new Status(true, organizations.get(0)) : new Status(false, null);
    }

    public String begin(String organizationId) {
        return begin(organizationId, null);
    }

    public String begin(String organizationId, String desktopRedirect) {
        var stored = stored(organizationId);
        if (stored == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "SSO is not configured");
        String state = random(32);
        String nonce = random(16);
        db.update("insert into oidc_login_states(state_hash,organization_id,redirect_uri,nonce,expires_at) values (?,?,?,?,?)",
                sha256(state), organizationId, desktopRedirect == null ? "" : desktopRedirect(desktopRedirect), nonce,
                System.currentTimeMillis() + 300_000);
        String authorizationEndpoint = discovery(stored.issuer()).path("authorization_endpoint").asText("");
        if (authorizationEndpoint.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Identity provider has no authorization endpoint");
        return authorizationEndpoint + (authorizationEndpoint.contains("?") ? "&" : "?")
                + "response_type=code&scope=" + encode("openid email profile")
                + "&client_id=" + encode(stored.clientId())
                + "&redirect_uri=" + encode(absoluteCallback(organizationId))
                + "&state=" + encode(state) + "&nonce=" + encode(nonce);
    }

    public record Login(AuthService.Actor member, String token) {}

    @Transactional
    public Completed complete(String organizationId, Callback callback) {
        if (callback == null || callback.code() == null || callback.state() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Authorization code and state are required");
        }
        var states = db.query("select nonce,expires_at,redirect_uri from oidc_login_states where state_hash=? and organization_id=?",
                (rs, n) -> new Object[]{rs.getString(1), rs.getLong(2), rs.getString(3)}, sha256(callback.state()), organizationId);
        if (states.isEmpty()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown or reused login state");
        db.update("delete from oidc_login_states where state_hash=?", sha256(callback.state()));
        long expires = (long) states.get(0)[1];
        if (expires < System.currentTimeMillis()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Login state expired");
        var stored = stored(organizationId);
        if (stored == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "SSO is not configured");
        String token = exchange(stored, organizationId, callback.code());
        JsonNode claims = verify(stored, organizationId, token, (String) states.get(0)[0]);
        String email = claims.path("email").asText("").trim().toLowerCase();
        if (email.isBlank() || !(claims.path("email_verified").isMissingNode() || claims.path("email_verified").asBoolean(false))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Identity provider did not verify an email address");
        }
        var member = db.query("select id,role,active from members where organization_id=? and email=?",
                (rs, n) -> new Object[]{rs.getString(1), rs.getString(2), rs.getBoolean(3)}, organizationId, email);
        if (member.isEmpty()) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "No enterprise member matches this identity");
        if (!Boolean.TRUE.equals(member.get(0)[2])) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Member is disabled");
        String mapped = role(claims, stored.mappings());
        if (mapped != null && !member.get(0)[1].equals("OWNER")) {
            db.update("update members set role=?,revision=revision+1 where id=?", mapped, member.get(0)[0]);
        }
        var login = issueFor(email);
        audit.audit(login.member(), "member.sso.login", login.member().id());
        String desktopRedirect = (String) states.get(0)[2];
        if (desktopRedirect == null || desktopRedirect.isBlank()) return new Completed(login, null, null);
        String handoff = random(32);
        db.update("delete from oidc_login_handoffs where expires_at<?", System.currentTimeMillis());
        db.update("insert into oidc_login_handoffs(handoff_hash,organization_id,member_id,expires_at) values (?,?,?,?)",
                sha256(handoff), organizationId, login.member().id(), System.currentTimeMillis() + 120_000);
        return new Completed(login, desktopRedirect, handoff);
    }

    /**
     * Exchanges a one-time desktop handoff for a fresh bearer session. The handoff is bound to
     * the organization that created it and deleted before the session is issued, so replay and
     * cross-organization use both fail.
     */
    @Transactional
    public AuthService.Login handoff(String organizationId, String handoff) {
        if (handoff == null || !handoff.matches("^[A-Za-z0-9_-]{20,128}$")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid login handoff");
        }
        var rows = db.query("select member_id,expires_at from oidc_login_handoffs where handoff_hash=? and organization_id=?",
                (rs, n) -> new Object[]{rs.getString(1), rs.getLong(2)}, sha256(handoff), organizationId);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unknown or reused login handoff");
        if (db.update("delete from oidc_login_handoffs where handoff_hash=?", sha256(handoff)) != 1) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unknown or reused login handoff");
        }
        if ((long) rows.get(0)[1] < System.currentTimeMillis()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Login handoff expired");
        }
        var actor = db.query("select id,organization_id,email,display_name,role,must_change_password from members where id=? and organization_id=? and active=true",
                (rs, n) -> new AuthService.Actor(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getBoolean(6)), rows.get(0)[0], organizationId).stream().findFirst();
        if (actor.isEmpty()) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Member is disabled");
        return auth.issueSession(actor.get());
    }

    private Login issueFor(String email) {
        var actor = db.query("select id,organization_id,email,display_name,role,must_change_password from members where email=?",
                (rs, n) -> new AuthService.Actor(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getBoolean(6)), email).stream().findFirst().orElseThrow();
        // The IdP already proves identity, so SSO never lands on the password-change gate.
        db.update("update members set must_change_password=false where id=?", actor.id());
        var fresh = new AuthService.Actor(actor.id(), actor.organizationId(), actor.email(), actor.displayName(),
                actor.role(), false);
        var login = auth.issueSession(fresh);
        return new Login(login.member(), login.token());
    }

    static String role(JsonNode claims, Map<String, String> mappings) {
        if (mappings == null || mappings.isEmpty()) return null;
        for (JsonNode group : claims.path("groups")) {
            String mapped = mappings.get(group.asText());
            if ("ADMIN".equals(mapped)) return "ADMIN";
        }
        for (JsonNode group : claims.path("groups")) {
            String mapped = mappings.get(group.asText());
            if (mapped != null) return mapped;
        }
        return null;
    }

    private String exchange(Stored stored, String organizationId, String code) {
        JsonNode metadata = discovery(stored.issuer());
        String endpoint = metadata.path("token_endpoint").asText("");
        if (endpoint.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Identity provider has no token endpoint");
        String secret = stored.secret().isBlank() ? "" : secrets(organizationId, false, stored.secret());
        String form = "grant_type=" + encode("authorization_code")
                + "&code=" + encode(code)
                + "&redirect_uri=" + encode(absoluteCallback(organizationId))
                + "&client_id=" + encode(stored.clientId())
                + (secret.isBlank() ? "" : "&client_secret=" + encode(secret));
        try {
            var request = HttpRequest.newBuilder(URI.create(httpsUrl(endpoint)))
                    .timeout(Duration.ofSeconds(15))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(form)).build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Identity provider rejected the authorization code");
            }
            String token = json.readTree(response.body()).path("id_token").asText("");
            if (token.isBlank()) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Identity provider returned no id_token");
            return token;
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Identity provider token exchange failed");
        }
    }

    private JsonNode discovery(String issuer) {
        try {
            var request = HttpRequest.newBuilder(URI.create(httpsUrl(issuer) + "/.well-known/openid-configuration"))
                    .timeout(Duration.ofSeconds(10)).GET().build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Identity provider discovery failed");
            return json.readTree(response.body());
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Identity provider discovery failed");
        }
    }

    /** The redirect URI registered at the IdP: this admin origin plus the callback path. */
    private String absoluteCallback(String organizationId) {
        return adminOrigin + callback(organizationId);
    }

    /**
     * A desktop callback must be a literal loopback HTTP endpoint picked by the app; anything
     * else (hostname tricks, paths, queries, credentials) is refused before it is stored.
     */
    static String desktopRedirect(String value) {
        try {
            var uri = URI.create(value);
            if (!"http".equals(uri.getScheme()) || !"127.0.0.1".equals(uri.getHost())
                    || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null
                    || uri.getPort() < 1024 || uri.getPort() > 65535 || !"/callback".equals(uri.getPath())
                    || value.length() > 512) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid desktop redirect");
            }
            return "http://127.0.0.1:" + uri.getPort() + "/callback";
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid desktop redirect");
        }
    }

    JsonNode verify(Stored stored, String organizationId, String token, String nonce) {
        JsonNode metadata = discovery(stored.issuer());
        try {
            var processor = new DefaultJWTProcessor<SecurityContext>();
            JWKSource<SecurityContext> keys = new RemoteJWKSet<>(new URL(httpsUrl(metadata.path("jwks_uri").asText())));
            processor.setJWSKeySelector(new JWSVerificationKeySelector<>(
                    Set.of(JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512, JWSAlgorithm.ES256, JWSAlgorithm.ES384), keys));
            var verifier = new DefaultJWTClaimsVerifier<SecurityContext>(
                    new JWTClaimsSet.Builder().issuer(stored.issuer()).audience(stored.clientId()).build(),
                    Set.of("sub", "exp", "iat", "aud", "iss"));
            verifier.setMaxClockSkew(30);
            processor.setJWTClaimsSetVerifier(verifier);
            JWTClaimsSet claims = processor.process(token, null);
            String claimNonce = claims.getStringClaim("nonce");
            if (claimNonce == null || !MessageDigest.isEqual(claimNonce.getBytes(StandardCharsets.UTF_8), nonce.getBytes(StandardCharsets.UTF_8))) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "id_token nonce mismatch");
            }
            return json.valueToTree(claims.getClaims());
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "id_token verification failed");
        }
    }

    private String secrets(String organizationId, boolean encrypt, String value) {
        return secrets.cryptOrganizationModel(encrypt, organizationId, value);
    }

    /**
     * IdP URLs must be HTTPS; plain HTTP is allowed only for a loopback host, which is what
     * RFC 8252 permits for a native/desktop redirect and what local development needs.
     */
    static String httpsUrl(String value) {
        try {
            var uri = URI.create(value);
            boolean loopback = "127.0.0.1".equals(uri.getHost()) || "localhost".equals(uri.getHost()) || "[::1]".equals(uri.getHost());
            boolean scheme = "https".equals(uri.getScheme()) || (loopback && "http".equals(uri.getScheme()));
            if (!scheme || uri.getHost() == null || uri.getUserInfo() != null
                    || uri.getQuery() != null || uri.getFragment() != null || value.length() > 512) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "HTTPS URL required");
            }
            return value;
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "HTTPS URL required");
        }
    }

    private static String encode(String value) {
        return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    static String random(int bytes) {
        byte[] buffer = new byte[bytes];
        RANDOM.nextBytes(buffer);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buffer);
    }

    static String newScimToken() {
        return random(36);
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String write(Object value) {
        try {
            return json.writeValueAsString(value);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
