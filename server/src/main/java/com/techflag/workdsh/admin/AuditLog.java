package com.techflag.workdsh.admin;

import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Append-only audit trail with a per-organization hash chain.
 *
 * <p>{@code audit_events} answers queries; {@code audit_chain} is the evidence:
 * every event is hashed together with the previous hash, so deleting, editing or
 * reordering a past event breaks verification from that point on. Retention
 * pruning removes both rows in the same transaction and records how many it
 * removed, so a cleanup cannot hide an event without leaving a trace of itself.
 */
@Service
public class AuditLog {
    static final String GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";

    private final JdbcTemplate db;

    public AuditLog(JdbcTemplate db) {
        this.db = db;
    }

    public record Link(long sequence, String eventId, String actorId, String action, String targetId,
                       long occurredAt, String previousHash, String hash) {}

    public record Integrity(long events, boolean intact, Long brokenAt) {}

    public record Prune(long before, long removed) {}

    void record(AuthService.Actor actor, String action, String targetId) {
        String eventId = UUID.randomUUID().toString();
        long occurredAt = System.currentTimeMillis();
        db.update("insert into audit_events(id,organization_id,actor_id,action,target_id,occurred_at) values (?,?,?,?,?,?)",
                eventId, actor.organizationId(), actor.id(), action, targetId, new Timestamp(occurredAt));
        append(actor.organizationId(), eventId, actor.id(), action, targetId, occurredAt);
    }

    /**
     * A refusal is recorded in its own transaction: the refused request is rolled
     * back, and the evidence that it was refused must survive that rollback.
     */
    @org.springframework.transaction.annotation.Transactional(propagation = org.springframework.transaction.annotation.Propagation.REQUIRES_NEW)
    public void recordRefused(AuthService.Actor actor, String action, String targetId) {
        record(actor, action, targetId);
    }

    /** Retries only on a concurrent append; the chain itself is never rewritten. */
    private void append(String organizationId, String eventId, String actorId, String action, String targetId, long occurredAt) {
        for (int attempt = 0; attempt < 5; attempt++) {
            Long last = db.queryForObject("select max(sequence) from audit_chain where organization_id=?", Long.class, organizationId);
            long sequence = last == null ? 1 : last + 1;
            String previous = last == null ? GENESIS
                    : db.queryForObject("select hash from audit_chain where organization_id=? and sequence=?", String.class, organizationId, last);
            String hash = hash(previous, eventId, actorId, action, targetId, occurredAt);
            try {
                db.update("insert into audit_chain(organization_id,sequence,event_id,actor_id,action,target_id,occurred_at,previous_hash,hash) values (?,?,?,?,?,?,?,?,?)",
                        organizationId, sequence, eventId, actorId, action, targetId, occurredAt, previous, hash);
                return;
            } catch (DuplicateKeyException raced) {
                // Another writer took this sequence first; recompute against the new tail.
            }
        }
        throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Audit chain is busy; retry the operation");
    }

    static String hash(String previous, String eventId, String actorId, String action, String targetId, long occurredAt) {
        String value = previous + "\n" + eventId + "\n" + actorId + "\n" + action + "\n" + targetId + "\n" + occurredAt;
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Recomputes every retained link from the newest retention checkpoint, so cleanup does not break evidence. */
    public Integrity verify(String organizationId) {
        var links = db.query("select sequence,event_id,actor_id,action,target_id,occurred_at,previous_hash,hash from audit_chain where organization_id=? order by sequence",
                (rs, n) -> new Link(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5),
                        rs.getLong(6), rs.getString(7), rs.getString(8)), organizationId);
        String previous = GENESIS;
        long expected = 1;
        var checkpoint = db.query("select sequence,hash from audit_retention_checkpoints where organization_id=? order by sequence desc limit 1",
                (rs, n) -> new Object[]{rs.getLong(1), rs.getString(2)}, organizationId);
        if (!checkpoint.isEmpty()) {
            expected = (long) checkpoint.get(0)[0] + 1;
            previous = (String) checkpoint.get(0)[1];
        }
        for (var link : links) {
            if (link.sequence() != expected || !previous.equals(link.previousHash())
                    || !hash(previous, link.eventId(), link.actorId(), link.action(), link.targetId(), link.occurredAt()).equals(link.hash())) {
                return new Integrity(links.size(), false, link.sequence());
            }
            previous = link.hash();
            expected++;
        }
        return new Integrity(links.size(), true, null);
    }

    /** Legal export: the chain plus the event rows, so an outside reader can re-verify offline. */
    public void export(String organizationId, HttpServletResponse response) {
        var rows = db.query("select c.sequence,c.occurred_at,c.actor_id,c.action,c.target_id,c.event_id,c.previous_hash,c.hash from audit_chain c where c.organization_id=? order by c.sequence",
                (rs, n) -> new Object[]{rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getString(4), rs.getString(5),
                        rs.getString(6), rs.getString(7), rs.getString(8)}, organizationId);
        StringBuilder csv = new StringBuilder("sequence,occurred_at,actor_id,action,target_id,event_id,previous_hash,hash\n");
        List<Object[]> values = new ArrayList<>(rows);
        for (var row : values) {
            for (int i = 0; i < row.length; i++) {
                if (i > 0) csv.append(',');
                if (i == 1) {
                    csv.append(Instant.ofEpochMilli((Long) row[i]).toString());
                    continue;
                }
                csv.append(csvCell(row[i]));
            }
            csv.append('\n');
        }
        response.setStatus(HttpStatus.OK.value());
        response.setHeader("Cache-Control", "no-store");
        response.setContentType("text/csv;charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"audit-chain.csv\"");
        try {
            response.getOutputStream().write(csv.toString().getBytes(StandardCharsets.UTF_8));
        } catch (java.io.IOException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Audit export failed");
        }
    }

    private static String csvCell(Object value) {
        if (value == null) return "UNKNOWN";
        String text = value.toString();
        return text.contains(",") || text.contains("\"") || text.contains("\n") ? '"' + text.replace("\"", "\"\"") + '"' : text;
    }

    /**
     * Removes evidence older than the retention cutoff and records the removal in
     * the chain itself, so the gap is attributable rather than silent.
     */
    public Prune prune(AuthService.Actor actor, long beforeMillis) {
        if (beforeMillis <= 0 || beforeMillis >= System.currentTimeMillis()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Retention cutoff must be in the past");
        }
        long events = db.queryForObject("select count(*) from audit_events where organization_id=? and occurred_at<?", Long.class, actor.organizationId(), new Timestamp(beforeMillis));
        record(actor, "audit.retention.pruned", UUID.nameUUIDFromBytes(
                (actor.organizationId() + ":prune:" + beforeMillis).getBytes(StandardCharsets.UTF_8)).toString());
        // The checkpoint is the last pruned link, and pruning is by sequence so the
        // retained chain stays contiguous even if two writers interleaved timestamps.
        var cutoff = db.query("select sequence,hash from audit_chain where organization_id=? and occurred_at<? order by sequence desc limit 1",
                (rs, n) -> new Object[]{rs.getLong(1), rs.getString(2)}, actor.organizationId(), beforeMillis);
        if (!cutoff.isEmpty()) {
            long sequence = (long) cutoff.get(0)[0];
            db.update("delete from audit_chain where organization_id=? and sequence<=?", actor.organizationId(), sequence);
            db.update("delete from audit_events where organization_id=? and occurred_at<?", actor.organizationId(), new Timestamp(beforeMillis));
            db.update("insert into audit_retention_checkpoints(organization_id,sequence,hash,pruned_at) values (?,?,?,?)",
                    actor.organizationId(), sequence, (String) cutoff.get(0)[1], System.currentTimeMillis());
        }
        return new Prune(beforeMillis, events);
    }
}
