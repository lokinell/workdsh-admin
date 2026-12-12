package com.techflag.workdsh.admin;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Member-authenticated business extension transport.
 *
 * <p>The Desktop enterprise account plugin maps {@code workdshEnterprise.request()}
 * to {@code /api/extensions/{plugin}/{operation}} with the member login bearer.
 * This controller authenticates the member and dispatches to an explicitly
 * registered server-side handler; an unknown plugin or operation is a 404 and is
 * never treated as an authorized generic proxy. Business permissions remain the
 * handler's responsibility, and every call is audited with the real member and
 * organization.
 */
@RestController
@RequestMapping("/api/extensions")
public class ExtensionsController {
    /** One explicitly registered business operation. */
    public interface Handler {
        String plugin();

        String operation();

        Object handle(AuthService.Actor actor, JsonNode body);
    }

    private static final int MAX_BODY_BYTES = 8 * 1024 * 1024;
    private static final java.util.regex.Pattern IDENTIFIER = java.util.regex.Pattern.compile("[a-z][a-z0-9-]{0,63}");

    private final AuthService auth;
    private final JdbcTemplate db;
    private final List<Handler> handlers;

    public ExtensionsController(AuthService auth, JdbcTemplate db, List<Handler> handlers) {
        this.auth = auth;
        this.db = db;
        this.handlers = List.copyOf(handlers);
    }

    @GetMapping("/{plugin}/{operation}")
    public Object get(
            @RequestHeader(value = "Authorization", required = false) String bearer,
            @PathVariable String plugin,
            @PathVariable String operation) {
        return dispatch(bearer, plugin, operation, null);
    }

    @PostMapping("/{plugin}/{operation}")
    public Object post(
            @RequestHeader(value = "Authorization", required = false) String bearer,
            @PathVariable String plugin,
            @PathVariable String operation,
            @RequestBody(required = false) JsonNode body) {
        return dispatch(bearer, plugin, operation, body);
    }

    private Object dispatch(String bearer, String plugin, String operation, JsonNode body) {
        if (!IDENTIFIER.matcher(plugin).matches() || !IDENTIFIER.matcher(operation).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid extension operation");
        }
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        if (body != null && body.toString().getBytes(StandardCharsets.UTF_8).length > MAX_BODY_BYTES) {
            throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "Extension body is too large");
        }
        var handler = handlers.stream()
                .filter(candidate -> candidate.plugin().equals(plugin) && candidate.operation().equals(operation))
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown extension operation"));
        var value = handler.handle(actor, body);
        audit(actor, "extension." + plugin + "." + operation, plugin);
        return value;
    }

    private void audit(AuthService.Actor actor, String action, String targetId) {
        db.update("insert into audit_events(id,organization_id,actor_id,action,target_id,occurred_at) values (?,?,?,?,?,?)",
                UUID.randomUUID().toString(), actor.organizationId(), actor.id(), action, targetId,
                Timestamp.from(Instant.now()));
    }
}
