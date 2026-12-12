package com.techflag.workdsh.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletResponse;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * SCIM 2.0 user provisioning for one organization.
 *
 * <p>Deactivation is the offboarding path: a SCIM {@code active=false} disables
 * the member, drops every browser session, and is audited. Unknown identities
 * are created only when the caller supplies an email on the organization's
 * verified domain, so a leaked SCIM token cannot mint members elsewhere.
 */
@RestController
@RequestMapping("/scim/v2")
public class ScimController {
    private static final String USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
    private static final String LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final AuthService auth;
    private final MemberController audit;
    private final OidcLogin oidc;
    private final DesktopDevices devices;

    public ScimController(JdbcTemplate db, ObjectMapper json, AuthService auth, MemberController audit, OidcLogin oidc,
                          DesktopDevices devices) {
        this.db = db;
        this.json = json;
        this.auth = auth;
        this.audit = audit;
        this.oidc = oidc;
        this.devices = devices;
    }

    private String organization(String bearer) {
        if (bearer == null || !bearer.startsWith("Bearer ") || bearer.length() > 512) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "SCIM token required");
        }
        String hash = OidcLogin.sha256(bearer.substring(7));
        return db.queryForList("select organization_id from organization_identity_providers where scim_token_hash=?",
                String.class, hash).stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "SCIM token required"));
    }

    private AuthService.Actor serviceActor(String organizationId) {
        return db.query("select id,organization_id,email,display_name,role from members where organization_id=? and role in ('OWNER','ADMIN') and active=true order by case role when 'OWNER' then 0 else 1 end",
                (rs, n) -> new AuthService.Actor(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), false), organizationId).stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Organization has no active admin to audit as"));
    }

    record Row(String id, String email, String name, String role, boolean active, long revision) {}

    private List<Row> rows(String organizationId, String filter) {
        String where = "organization_id=?";
        List<Object> args = new ArrayList<>(List.of(organizationId));
        if (filter != null && !filter.isBlank()) {
            var matcher = java.util.regex.Pattern.compile("^userName eq \"([^\"]{1,254})\"$").matcher(filter.trim());
            if (!matcher.matches()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported SCIM filter");
            where += " and lower(email)=lower(?)";
            args.add(matcher.group(1));
        }
        return db.query("select id,email,display_name,role,active,revision from members where " + where + " order by email",
                (rs, n) -> new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getBoolean(5), rs.getLong(6)), args.toArray());
    }

    private Map<String, Object> resource(Row row) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("schemas", List.of(USER_SCHEMA));
        map.put("id", row.id());
        map.put("userName", row.email());
        map.put("active", row.active());
        map.put("displayName", row.name());
        map.put("meta", Map.of("resourceType", "User", "version", "W/\"" + row.revision() + "\""));
        return map;
    }

    @GetMapping("/Users")
    public Map<String, Object> listUsers(@RequestHeader(value = "Authorization", required = false) String bearer,
                                         @RequestParam(value = "filter", required = false) String filter,
                                         HttpServletResponse response) {
        var org = organization(bearer);
        var rows = rows(org, filter);
        response.setHeader("Cache-Control", "no-store");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("schemas", List.of(LIST_SCHEMA));
        body.put("totalResults", rows.size());
        body.put("itemsPerPage", rows.size());
        body.put("startIndex", 1);
        body.put("Resources", rows.stream().map(this::resource).toList());
        return body;
    }

    @GetMapping("/Users/{id}")
    public Map<String, Object> user(@RequestHeader(value = "Authorization", required = false) String bearer,
                                    @PathVariable String id) {
        var org = organization(bearer);
        return rows(org, null).stream().filter(row -> row.id().equals(id)).findFirst()
                .map(this::resource)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown SCIM user"));
    }

    @PostMapping("/Users")
    @org.springframework.web.bind.annotation.ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public Map<String, Object> create(@RequestHeader(value = "Authorization", required = false) String bearer,
                                      @RequestBody JsonNode body) {
        var org = organization(bearer);
        String email = body.path("userName").asText("").trim().toLowerCase();
        if (email.isBlank() || email.length() > 254 || !email.contains("@")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "userName must be an email address");
        }
        if (!onOrganizationDomain(org, email)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Email is outside the organization domains");
        }
        if (!rows(org, "userName eq \"" + email + "\"").isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A member with this email already exists", null);
        }
        String id = UUID.randomUUID().toString();
        String password = auth.newTemporaryPassword();
        db.update("insert into members(id,organization_id,email,display_name,role,password_hash,must_change_password,active,revision) values (?,?,?,?,?,?,true,true,1)",
                id, org, email, body.path("displayName").asText(email), "MEMBER", auth.encode(password));
        audit.audit(serviceActor(org), "member.scim.created", id);
        Map<String, Object> created = new LinkedHashMap<>(resource(rows(org, "userName eq \"" + email + "\"").get(0)));
        // Returned exactly once so the IdP can hand the user their first password.
        created.put("temporaryPassword", password);
        return created;
    }

    /** A leaked SCIM token may only provision addresses on domains the organization already uses. */
    private boolean onOrganizationDomain(String organizationId, String email) {
        String domain = email.substring(email.indexOf('@') + 1).toLowerCase();
        List<String> known = db.queryForList("select email from members where organization_id=?", String.class, organizationId);
        if (known.isEmpty()) return true;
        return known.stream().anyMatch(existing -> existing.toLowerCase().endsWith("@" + domain));
    }

    @PatchMapping("/Users/{id}")
    @Transactional
    public Map<String, Object> patch(@RequestHeader(value = "Authorization", required = false) String bearer,
                                     @PathVariable String id, @RequestBody JsonNode body) {
        var org = organization(bearer);
        var current = rows(org, null).stream().filter(row -> row.id().equals(id)).findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown SCIM user"));
        Boolean active = null;
        String displayName = null;
        for (JsonNode operation : body.path("Operations")) {
            String path = operation.path("path").asText("");
            JsonNode value = operation.path("value");
            if ("active".equalsIgnoreCase(path) || value.isBoolean()) {
                active = value.isBoolean() ? value.asBoolean() : value.path("active").asBoolean(current.active());
            }
            if ("displayName".equalsIgnoreCase(path) && value.isTextual()) {
                displayName = value.asText();
            }
        }
        if (displayName != null && !displayName.isBlank() && displayName.length() <= 128) {
            db.update("update members set display_name=?,revision=revision+1 where id=? and organization_id=?",
                    displayName, id, org);
        }
        if (active != null && active != current.active()) {
            db.update("update members set active=?,revision=revision+1 where id=? and organization_id=?", active, id, org);
            if (!active) {
                db.update("delete from auth_sessions where member_id=?", id);
                devices.revokeAll(org, id);
                audit.audit(serviceActor(org), "member.scim.deactivated", id);
            } else {
                audit.audit(serviceActor(org), "member.scim.reactivated", id);
            }
        }
        return resource(rows(org, null).stream().filter(row -> row.id().equals(id)).findFirst().orElseThrow());
    }

    @DeleteMapping("/Users/{id}")
    @org.springframework.web.bind.annotation.ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@RequestHeader(value = "Authorization", required = false) String bearer, @PathVariable String id) {
        var org = organization(bearer);
        var current = rows(org, null).stream().filter(row -> row.id().equals(id)).findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown SCIM user"));
        if ("OWNER".equals(current.role())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "The organization owner cannot be removed over SCIM");
        }
        db.update("update members set active=false,revision=revision+1 where id=? and organization_id=?", id, org);
        db.update("delete from auth_sessions where member_id=?", id);
        devices.revokeAll(org, id);
        audit.audit(serviceActor(org), "member.scim.deleted", id);
    }

    @GetMapping("/Groups")
    public Map<String, Object> groups(@RequestHeader(value = "Authorization", required = false) String bearer) {
        var org = organization(bearer);
        var provider = oidc.stored(org);
        List<Map<String, Object>> resources = new ArrayList<>();
        if (provider != null) {
            provider.mappings().forEach((group, role) -> resources.add(Map.of(
                    "schemas", List.of("urn:ietf:params:scim:schemas:core:2.0:Group"),
                    "id", UUID.nameUUIDFromBytes((org + ":" + group).getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString(),
                    "displayName", group,
                    "meta", Map.of("resourceType", "Group", "role", role))));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("schemas", List.of(LIST_SCHEMA));
        body.put("totalResults", resources.size());
        body.put("itemsPerPage", resources.size());
        body.put("startIndex", 1);
        body.put("Resources", resources);
        return body;
    }
}
