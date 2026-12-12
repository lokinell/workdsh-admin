package com.techflag.workdsh.admin;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Organization data-loss terms for synchronized visible text.
 *
 * <p>These are literal, case-insensitive markers ("薪酬", "patient record") the
 * organization has decided must never leave a member machine. A snapshot that
 * contains one is refused whole: nothing from that request is stored, so a
 * blocked message cannot be smuggled in by resending the surrounding prefix.
 * This is a policy gate, not a classifier — it catches what the organization
 * names, not what it forgot to name.
 */
@Service
public class DlpPolicies {
    static final int MAX_TERM_LENGTH = 128;

    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final AuditLog log;

    public DlpPolicies(JdbcTemplate db, ObjectMapper json, AuditLog log) {
        this.db = db;
        this.json = json;
        this.log = log;
    }

    public record Policy(List<String> terms, int retentionDays, long revision) {}

    public Policy read(String organizationId) {
        var rows = db.query("select terms_json,retention_days,revision from organization_dlp_policies where organization_id=?",
                (rs, n) -> {
                    try {
                        return new Policy(json.readValue(rs.getString(1), new TypeReference<List<String>>() {}), rs.getInt(2), rs.getLong(3));
                    } catch (Exception e) {
                        throw new IllegalStateException("Invalid DLP policy");
                    }
                }, organizationId);
        return rows.isEmpty() ? new Policy(List.of(), 365, 0) : rows.get(0);
    }

    @Transactional
    public Policy update(AuthService.Actor actor, Policy input) {
        if (!actor.role().equals("OWNER")) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only the owner may change the DLP policy");
        }
        if (input == null || input.terms() == null || input.terms().size() > 200) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid DLP terms");
        }
        if (input.retentionDays() < 1 || input.retentionDays() > 3650) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Retention must be 1 to 3650 days");
        }
        var unique = new LinkedHashSet<String>();
        for (String term : input.terms()) {
            if (term == null || term.isBlank() || term.length() > MAX_TERM_LENGTH
                    || term.chars().anyMatch(Character::isISOControl)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid DLP term");
            }
            unique.add(term.trim());
        }
        String payload;
        try {
            payload = json.writeValueAsString(new ArrayList<>(unique));
        } catch (Exception e) {
            throw new IllegalStateException("Cannot save DLP policy", e);
        }
        if (input.revision() == 0) {
            try {
                db.update("insert into organization_dlp_policies(organization_id,terms_json,retention_days,revision) values (?,?,?,1)",
                        actor.organizationId(), payload, input.retentionDays());
            } catch (DuplicateKeyException raced) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Policy changed; refresh first");
            }
        } else if (db.update("update organization_dlp_policies set terms_json=?,retention_days=?,revision=revision+1 where organization_id=? and revision=?",
                payload, input.retentionDays(), actor.organizationId(), input.revision()) != 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Policy changed; refresh first");
        }
        log.record(actor, "organization.dlp.updated", actor.organizationId());
        return read(actor.organizationId());
    }

    /** Returns the first organization term found in any entry, or null when every entry passes. */
    String violation(String organizationId, List<String> texts) {
        List<String> terms = read(organizationId).terms();
        if (terms.isEmpty()) return null;
        for (String text : texts) {
            String lower = text.toLowerCase(Locale.ROOT);
            for (String term : terms) if (lower.contains(term.toLowerCase(Locale.ROOT))) return term;
        }
        return null;
    }

    /** Audits a refusal without storing the matched text or the term that matched. */
    void refused(AuthService.Actor actor, String sessionId, String requestId) {
        log.recordRefused(actor, "session.dlp.blocked", java.util.UUID.nameUUIDFromBytes(
                (actor.organizationId() + ":" + actor.id() + ":" + sessionId + ":" + requestId)
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString());
    }

}
