package com.techflag.workdsh.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;
import jakarta.annotation.PreDestroy;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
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

        /** Mutating operations must carry an Idempotency-Key so a retry cannot double-apply. */
        default boolean isWrite() { return false; }
    }

    static final int MAX_BODY_BYTES = 8 * 1024 * 1024;
    static final Pattern IDENTIFIER = Pattern.compile("[a-z][a-z0-9-]{0,63}");
    static final Pattern IDEMPOTENCY_KEY = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    /** Client-asserted identity is never trusted; the actor comes from the session. */
    private static final Set<String> IDENTITY_FIELDS =
            Set.of("organizationId", "organization", "memberId", "actorId", "actor");

    private final AuthService auth;
    private final JdbcTemplate db;
    private final MemberController audit;
    private final ExtensionAuthorizations authorizations;
    private final ObjectMapper json;
    private final List<Handler> handlers;
    private final long timeoutMillis;
    private final ExecutorService worker = Executors.newFixedThreadPool(8, runnable -> {
        Thread thread = new Thread(runnable, "extension-handler");
        thread.setDaemon(true);
        return thread;
    });

    public ExtensionsController(AuthService auth, JdbcTemplate db, MemberController audit,
                                ExtensionAuthorizations authorizations, ObjectMapper json,
                                List<Handler> handlers,
                                @Value("${workdsh.extensions.timeout-ms:10000}") long timeoutMillis) {
        this.auth = auth;
        this.db = db;
        this.audit = audit;
        this.authorizations = authorizations;
        this.json = json;
        this.handlers = List.copyOf(handlers);
        this.timeoutMillis = timeoutMillis;
    }

    @PreDestroy
    void shutdown() {
        worker.shutdownNow();
    }

    @GetMapping("/{plugin}/{operation}")
    public Object get(
            @RequestHeader(value = "Authorization", required = false) String bearer,
            @PathVariable String plugin,
            @PathVariable String operation,
            HttpServletRequest request) {
        if (request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Extension reads must not carry a body");
        }
        return dispatch(bearer, plugin, operation, null, null);
    }

    @PostMapping("/{plugin}/{operation}")
    public Object post(
            @RequestHeader(value = "Authorization", required = false) String bearer,
            @RequestHeader(value = "Idempotency-Key", required = false) String idempotencyKey,
            @PathVariable String plugin,
            @PathVariable String operation,
            @RequestBody(required = false) JsonNode body) {
        return dispatch(bearer, plugin, operation, body, idempotencyKey);
    }

    private Object dispatch(String bearer, String plugin, String operation, JsonNode body, String idempotencyKey) {
        if (!IDENTIFIER.matcher(plugin).matches() || !IDENTIFIER.matcher(operation).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid extension operation");
        }
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        if (body != null) {
            if (body.toString().getBytes(StandardCharsets.UTF_8).length > MAX_BODY_BYTES) {
                throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "Extension body is too large");
            }
            if (body.isObject()) {
                for (String field : IDENTITY_FIELDS) {
                    if (body.has(field)) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Extension body must not assert identity");
                    }
                }
            }
        }
        if (!authorizations.enabled(actor.organizationId(), plugin)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Extension is disabled for this organization");
        }
        var handler = handlers.stream()
                .filter(candidate -> candidate.plugin().equals(plugin) && candidate.operation().equals(operation))
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown extension operation"));
        String key = idempotencyKey == null || idempotencyKey.isBlank() ? null : idempotencyKey;
        if (key != null && !IDEMPOTENCY_KEY.matcher(key).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid Idempotency-Key");
        }
        if (key == null && handler.isWrite()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Idempotency-Key is required for write operations");
        }
        String requestHash = key == null ? null : digest(plugin + "/" + operation + "\n" + (body == null ? "" : body));
        if (key != null) {
            String stored = replay(actor, plugin, operation, key, requestHash);
            if (stored != null) return readTree(stored);
        }
        String response;
        try {
            response = json.writeValueAsString(execute(handler, actor, body));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Extension response is not serializable");
        }
        if (key != null) {
            try {
                db.update("insert into extension_idempotency(organization_id,member_id,plugin,operation,idempotency_key,request_hash,response_json,created_at) values (?,?,?,?,?,?,?,?)",
                        actor.organizationId(), actor.id(), plugin, operation, key, requestHash, response, System.currentTimeMillis());
            } catch (DuplicateKeyException concurrent) {
                String stored = replay(actor, plugin, operation, key, requestHash);
                if (stored != null) return readTree(stored);
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Idempotency key was reused with different content");
            }
        }
        audit.audit(actor, "extension." + plugin + "." + operation, plugin);
        return readTree(response);
    }

    /** Runs one business handler under the documented wall-clock limit. */
    private Object execute(Handler handler, AuthService.Actor actor, JsonNode body) {
        CompletableFuture<Object> call = CompletableFuture.supplyAsync(() -> handler.handle(actor, body), worker);
        try {
            return call.get(timeoutMillis, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            call.cancel(true);
            throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "Extension operation timed out");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Extension operation was interrupted");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof ResponseStatusException status) throw status;
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Extension operation failed");
        }
    }

    /** Returns the stored response of an accepted write, or null when this key is new. */
    private String replay(AuthService.Actor actor, String plugin, String operation, String key, String requestHash) {
        var rows = db.query("select request_hash,response_json from extension_idempotency where organization_id=? and member_id=? and plugin=? and operation=? and idempotency_key=?",
                (rs, n) -> new String[]{rs.getString(1), rs.getString(2)}, actor.organizationId(), actor.id(), plugin, operation, key);
        if (rows.isEmpty()) return null;
        if (!rows.get(0)[0].equals(requestHash)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Idempotency key was reused with different content");
        }
        return rows.get(0)[1];
    }

    private JsonNode readTree(String value) {
        try {
            return json.readTree(value);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Extension response is unreadable");
        }
    }

    static String digest(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

}
