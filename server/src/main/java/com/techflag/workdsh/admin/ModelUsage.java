package com.techflag.workdsh.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Usage attribution and budget enforcement for the internal model gateway.
 *
 * <p>Every accepted gateway request is billed to one member and one project, and
 * the same request key can never be billed twice. Token counts come from the
 * upstream {@code usage} block; when the upstream reports nothing the metric is
 * stored as unknown rather than zero.
 */
@Service
public class ModelUsage {
    static final Pattern PROJECT = Pattern.compile("[A-Za-z0-9_.:-]{1,64}");
    static final String UNKNOWN = "UNKNOWN";
    static final String REPORTED = "REPORTED";

    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final MemberController audit;

    public ModelUsage(JdbcTemplate db, ObjectMapper json, MemberController audit) {
        this.db = db;
        this.json = json;
        this.audit = audit;
    }

    public record Charge(String memberId, String project, String requestKey) {}

    public record Quota(String scope, String scopeId, Long tokenLimit, Long requestLimit, long revision) {}

    /** One aggregated row: {@code scope} is MEMBER or PROJECT, {@code scopeId} its identity. */
    public record Usage(String scope, String scopeId, String label, long requests,
                        Long tokens, Long unknownTokenRequests) {}

    /** A member's own usage plus the effective quota; unknown token metrics stay null. */
    public record MemberUsage(long requests, Long tokens, long unknownTokenRequests,
                              String quotaScope, Long tokenLimit, Long requestLimit, Long quotaRevision) {}

    /** Identity a gateway key request is billed to: the member and project named by the caller. */
    public record Caller(String memberId, String project) {}

    static void validProject(String project) {
        if (project != null && !PROJECT.matcher(project).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid project identifier");
        }
    }

    /** Resolves the billed member for a gateway call from an explicit member header. */
    public Caller caller(String organizationId, String memberId, String project) {
        validProject(project);
        if (memberId == null || memberId.isBlank()) {
            return new Caller(null, project == null || project.isBlank() ? "unattributed" : project);
        }
        var rows = db.queryForList("select id from members where organization_id=? and id=? and active=true",
                String.class, organizationId, memberId);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown member for usage attribution");
        }
        return new Caller(rows.get(0), project == null || project.isBlank() ? "unattributed" : project);
    }

    /** Actor recorded for a refusal that arrives on the gateway key instead of an admin session. */
    static AuthService.Actor gatewayActor(String organizationId, Caller caller) {
        return new AuthService.Actor(caller.memberId() == null ? "model-gateway" : caller.memberId(), organizationId, "", "模型网关", "MEMBER", false);
    }

    /** Refuses the call before it reaches the supplier when a quota is already exhausted, and records it. */
    public void enforce(String organizationId, Caller caller) {
        var auditActor = gatewayActor(organizationId, caller);
        var quota = match(organizationId, caller);
        if (quota == null) return;
        long requests = requests(organizationId, quota);
        long tokens = tokens(organizationId, quota);
        String reason = null;
        if (quota.requestLimit() != null && requests >= quota.requestLimit()) reason = "Request quota exhausted";
        else if (quota.tokenLimit() != null && tokens >= quota.tokenLimit()) reason = "Token budget exhausted";
        if (reason == null) return;
        // audit_events.target_id is a 36-character column; project names are free-form.
        audit.audit(auditActor, quota.scope().equals("MEMBER") ? "model.quota.member.exceeded" : "model.quota.project.exceeded",
                UUID.nameUUIDFromBytes((organizationId + ":" + quota.scope() + ":" + quota.scopeId()).getBytes(StandardCharsets.UTF_8)).toString());
        throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, reason);
    }

    private Quota match(String organizationId, Caller caller) {
        var rows = db.query("select scope,scope_id,token_limit,request_limit,revision from model_usage_quotas where organization_id=? and ((scope='MEMBER' and scope_id=?) or (scope='PROJECT' and scope_id=?) or (scope='ORGANIZATION' and scope_id=?))",
                (rs, n) -> new Quota(rs.getString(1), rs.getString(2),
                        rs.getObject(3) == null ? null : rs.getLong(3),
                        rs.getObject(4) == null ? null : rs.getLong(4), rs.getLong(5)),
                organizationId, caller.memberId() == null ? "" : caller.memberId(), caller.project(), organizationId);
        // A member quota is the most specific, then the project, then the organization.
        for (String scope : List.of("MEMBER", "PROJECT", "ORGANIZATION")) {
            for (var quota : rows) if (quota.scope().equals(scope)) return quota;
        }
        return null;
    }

    private long requests(String organizationId, Quota quota) {
        String column = quota.scope().equals("MEMBER") ? "member_id" : quota.scope().equals("PROJECT") ? "project" : "organization_id";
        Long value = db.queryForObject("select count(*) from model_gateway_usage where organization_id=? and " + column + "=?",
                Long.class, organizationId, quota.scopeId());
        return value == null ? 0 : value;
    }

    private long tokens(String organizationId, Quota quota) {
        String column = quota.scope().equals("MEMBER") ? "member_id" : quota.scope().equals("PROJECT") ? "project" : "organization_id";
        Long value = db.queryForObject("select coalesce(sum(total_tokens),0) from model_gateway_usage where organization_id=? and " + column + "=?",
                Long.class, organizationId, quota.scopeId());
        return value == null ? 0 : value;
    }

    /**
     * Records one gateway request. Returns false when this request key was already billed.
     */
    @Transactional
    public boolean record(String organizationId, Caller caller, String provider, String model, String protocol,
                          String requestKey, JsonNode usage) {
        JsonNode prompt = usage == null ? null : usage.get("prompt_tokens");
        JsonNode completion = usage == null ? null : usage.get("completion_tokens");
        JsonNode total = usage == null ? null : usage.get("total_tokens");
        if (total == null && usage != null) total = usage.get("input_tokens");
        Long promptTokens = integral(prompt);
        Long completionTokens = integral(completion);
        Long totalTokens = integral(total);
        if (totalTokens == null && promptTokens != null && completionTokens != null) totalTokens = promptTokens + completionTokens;
        boolean known = promptTokens != null || completionTokens != null || totalTokens != null;
        try {
            db.update("insert into model_gateway_usage(id,organization_id,member_id,project,provider,model,protocol,request_key,prompt_tokens,completion_tokens,total_tokens,metric_source,occurred_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    UUID.randomUUID().toString(), organizationId, caller.memberId(), caller.project(), provider, model,
                    protocol, requestKey, promptTokens, completionTokens, totalTokens,
                    known ? REPORTED : UNKNOWN, System.currentTimeMillis());
        } catch (org.springframework.dao.DuplicateKeyException duplicate) {
            return false;
        }
        warn(organizationId, caller);
        return true;
    }

    /** Audits the first billed request that puts an exhausted-at-80% quota into warning range. */
    private void warn(String organizationId, Caller caller) {
        var quota = match(organizationId, caller);
        if (quota == null) return;
        boolean nearLimit = quota.requestLimit() != null && requests(organizationId, quota) * 5 >= quota.requestLimit() * 4
                || quota.tokenLimit() != null && tokens(organizationId, quota) * 5 >= quota.tokenLimit() * 4;
        if (!nearLimit) return;
        String scope = quota.scope().toLowerCase(java.util.Locale.ROOT);
        String target = UUID.nameUUIDFromBytes((organizationId + ":" + quota.scope() + ":" + quota.scopeId()
                + ":" + quota.tokenLimit() + ":" + quota.requestLimit()).getBytes(StandardCharsets.UTF_8)).toString();
        String action = "model.quota." + scope + ".warning";
        if (db.queryForObject("select count(*) from audit_events where organization_id=? and action=? and target_id=?",
                Integer.class, organizationId, action, target) == 0) {
            audit.audit(gatewayActor(organizationId, caller), action, target);
        }
    }

    private static Long integral(JsonNode node) {
        return node != null && node.isIntegralNumber() && node.canConvertToLong() && node.asLong() >= 0 ? node.asLong() : null;
    }

    public record Update(List<Quota> quotas, long expectedRevision) {}

    public List<Quota> quotas(AuthService.Actor actor) {
        auth(actor);
        return db.query("select scope,scope_id,token_limit,request_limit,revision from model_usage_quotas where organization_id=? order by scope,scope_id",
                (rs, n) -> new Quota(rs.getString(1), rs.getString(2),
                        rs.getObject(3) == null ? null : rs.getLong(3),
                        rs.getObject(4) == null ? null : rs.getLong(4), rs.getLong(5)), actor.organizationId());
    }

    @Transactional
    public List<Quota> replace(AuthService.Actor actor, List<Quota> quotas) {
        auth(actor);
        if (quotas == null || quotas.size() > 200) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid quota list");
        }
        for (var quota : quotas) {
            if (quota == null || !List.of("MEMBER", "PROJECT", "ORGANIZATION").contains(quota.scope())
                    || quota.scopeId() == null || quota.scopeId().isBlank() || quota.scopeId().length() > 128
                    || (quota.tokenLimit() != null && quota.tokenLimit() < 0)
                    || (quota.requestLimit() != null && quota.requestLimit() < 0)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid quota");
            }
        }
        db.update("delete from model_usage_quotas where organization_id=?", actor.organizationId());
        for (var quota : quotas) {
            db.update("insert into model_usage_quotas(organization_id,scope,scope_id,token_limit,request_limit,revision) values (?,?,?,?,?,1)",
                    actor.organizationId(), quota.scope(), quota.scopeId(), quota.tokenLimit(), quota.requestLimit());
        }
        audit.audit(actor, "organization.model.quotas.updated", actor.organizationId());
        return quotas(actor);
    }

    public List<Usage> summary(AuthService.Actor actor) {
        auth(actor);
        List<Usage> result = new ArrayList<>();
        result.addAll(grouped(actor.organizationId(), "MEMBER"));
        result.addAll(grouped(actor.organizationId(), "PROJECT"));
        return result;
    }

    /** Member-facing view: only the caller's own attribution, never the organization summary. */
    public MemberUsage member(AuthService.Actor actor) {
        var row = db.query("select count(*),coalesce(sum(case when metric_source='REPORTED' then total_tokens else 0 end),0),"
                        + "sum(case when metric_source='UNKNOWN' then 1 else 0 end) from model_gateway_usage where organization_id=? and member_id=?",
                (rs, n) -> new long[]{rs.getLong(1), rs.getLong(2), rs.getLong(3)},
                actor.organizationId(), actor.id()).stream().findFirst().orElse(new long[]{0, 0, 0});
        long requests = row[0];
        long unknown = row[2];
        Long tokens = requests > 0 && unknown == requests ? null : row[1];
        var quota = match(actor.organizationId(), new Caller(actor.id(), null));
        return new MemberUsage(requests, tokens, unknown,
                quota == null ? null : quota.scope(), quota == null ? null : quota.tokenLimit(),
                quota == null ? null : quota.requestLimit(), quota == null ? null : quota.revision());
    }

    private List<Usage> grouped(String organizationId, String scope) {
        String column = scope.equals("MEMBER") ? "u.member_id" : "u.project";
        String join = scope.equals("MEMBER") ? " left join members m on m.id=u.member_id" : "";
        String name = scope.equals("MEMBER") ? "m.display_name" : "u.project";
        return db.query("select " + column + "," + name + ",coalesce(sum(case when u.metric_source='REPORTED' then u.total_tokens else 0 end),0),count(*),sum(case when u.metric_source='UNKNOWN' then 1 else 0 end) from model_gateway_usage u" + join
                        + " where u.organization_id=? group by " + column + "," + name + " order by 3 desc",
                (rs, n) -> {
                    String id = rs.getString(1);
                    long unknown = rs.getLong(5);
                    return new Usage(scope, id, rs.getString(2) == null ? (id == null ? "unattributed" : id) : rs.getString(2),
                            rs.getLong(4), unknown > 0 && rs.getLong(4) == unknown ? null : rs.getLong(3), unknown);
                }, organizationId);
    }

    /** Writes the usage rows as CSV for spreadsheet export. */
    public void exportCsv(AuthService.Actor actor, HttpServletResponse response) {
        auth(actor);
        var rows = db.query("select occurred_at,member_id,project,provider,model,protocol,prompt_tokens,completion_tokens,total_tokens,metric_source from model_gateway_usage where organization_id=? order by occurred_at",
                (rs, n) -> new Object[]{rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), rs.getString(6),
                        rs.getObject(7), rs.getObject(8), rs.getObject(9), rs.getString(10)}, actor.organizationId());
        StringBuilder csv = new StringBuilder("occurred_at,member_id,project,provider,model,protocol,prompt_tokens,completion_tokens,total_tokens,metric_source\n");
        for (var row : rows) {
            for (int i = 0; i < row.length; i++) {
                if (i > 0) csv.append(',');
                Object value = row[i];
                if (value == null) { csv.append(UNKNOWN); continue; }
                String text = i == 0 ? Instant.ofEpochMilli((Long) value).toString() : value.toString();
                csv.append(text.contains(",") || text.contains("\"") ? '"' + text.replace("\"", "\"\"") + '"' : text);
            }
            csv.append('\n');
        }
        response.setStatus(HttpStatus.OK.value());
        response.setHeader("Cache-Control", "no-store");
        response.setContentType("text/csv;charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"model-usage.csv\"");
        try {
            response.getOutputStream().write(csv.toString().getBytes(StandardCharsets.UTF_8));
        } catch (java.io.IOException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Usage export failed");
        }
        audit.audit(actor, "organization.model.usage.exported", actor.organizationId());
    }

    private void auth(AuthService.Actor actor) {
        if (!actor.admin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Admin role required");
    }

    /** Parses the upstream {@code usage} object from a buffered response body. */
    public JsonNode usageOf(byte[] body) {
        try {
            return json.readTree(body).path("usage");
        } catch (Exception e) {
            return null;
        }
    }
}
