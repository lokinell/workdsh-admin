package com.techflag.workdsh.admin;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Per-organization switch for each registered business extension.
 *
 * <p>A plugin with no stored row stays enabled, so installing this table does not
 * silently break a running integration. Once an organization switches a plugin
 * off, every operation of that plugin is refused before its handler runs.
 */
@Service
public class ExtensionAuthorizations {
    private final JdbcTemplate db;
    private final AuditLog log;

    public ExtensionAuthorizations(JdbcTemplate db, AuditLog log) {
        this.db = db;
        this.log = log;
    }

    public record Plugin(String plugin, boolean enabled, long revision, long calls, Long lastCalledAt) {}
    public record Change(Boolean enabled, long expectedRevision) {}

    public List<Plugin> list(String organizationId, List<ExtensionsController.Handler> handlers) {
        Map<String, long[]> usage = new LinkedHashMap<>();
        db.query("select action,count(*),max(occurred_at) from audit_events where organization_id=? and action like 'extension.%'"
                        + " and action not in ('extension.plugin.enabled','extension.plugin.disabled') group by action",
                rs -> {
                    // action is extension.<plugin>.<operation>; the summary is per plugin
                    String[] parts = rs.getString(1).split("\\.", 3);
                    if (parts.length < 3) return;
                    usage.merge(parts[1], new long[]{rs.getLong(2), rs.getTimestamp(3).getTime()},
                            (a, b) -> new long[]{a[0] + b[0], Math.max(a[1], b[1])});
                }, organizationId);
        Map<String, Object[]> policies = new LinkedHashMap<>();
        db.query("select plugin,enabled,revision from extension_authorizations where organization_id=?",
                rs -> {
                    policies.put(rs.getString(1), new Object[]{rs.getBoolean(2), rs.getLong(3)});
                }, organizationId);
        var names = new ArrayList<String>(policies.keySet());
        handlers.stream().map(ExtensionsController.Handler::plugin).distinct().sorted().forEach(p -> {
            if (!names.contains(p)) names.add(p);
        });
        var result = new ArrayList<Plugin>();
        for (String plugin : names) {
            Object[] policy = policies.get(plugin);
            long[] counters = usage.get(plugin);
            result.add(new Plugin(plugin, policy == null || (boolean) policy[0], policy == null ? 0 : (long) policy[1],
                    counters == null ? 0 : counters[0], counters == null ? null : counters[1]));
        }
        return result;
    }

    /** A plugin is enabled unless the organization explicitly switched it off. */
    public boolean enabled(String organizationId, String plugin) {
        var rows = db.queryForList("select enabled from extension_authorizations where organization_id=? and plugin=?", Boolean.class,
                organizationId, plugin);
        return rows.isEmpty() || Boolean.TRUE.equals(rows.get(0));
    }

    public Plugin change(AuthService.Actor actor, String plugin, Change change) {
        if (!ExtensionsController.IDENTIFIER.matcher(plugin).matches() || change == null || change.enabled() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid extension authorization");
        }
        if (change.expectedRevision() == 0) {
            try {
                db.update("insert into extension_authorizations(organization_id,plugin,enabled,revision) values (?,?,?,1)",
                        actor.organizationId(), plugin, change.enabled());
            } catch (DuplicateKeyException raced) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Extension authorization changed; refresh first");
            }
        } else if (db.update("update extension_authorizations set enabled=?,revision=revision+1 where organization_id=? and plugin=? and revision=?",
                change.enabled(), actor.organizationId(), plugin, change.expectedRevision()) != 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Extension authorization changed; refresh first");
        }
        log.record(actor, change.enabled() ? "extension.plugin.enabled" : "extension.plugin.disabled", plugin);
        return db.query("select plugin,enabled,revision from extension_authorizations where organization_id=? and plugin=?",
                (rs, n) -> new Plugin(rs.getString(1), rs.getBoolean(2), rs.getLong(3), 0, null),
                actor.organizationId(), plugin).get(0);
    }
}
