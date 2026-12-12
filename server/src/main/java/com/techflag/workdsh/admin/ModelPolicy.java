package com.techflag.workdsh.admin;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Organization model allow-list. When enabled, the gateway refuses every model outside it;
 * a disabled policy never claims to be managed.
 */
@Service
public class ModelPolicy {
    static final Pattern MODEL = Pattern.compile("[A-Za-z0-9._:/-]{1,128}");
    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final MemberController audit;

    public ModelPolicy(JdbcTemplate db, ObjectMapper json, MemberController audit) {
        this.db = db;
        this.json = json;
        this.audit = audit;
    }

    public record Policy(boolean enabled, List<String> allowedModels, long revision) {}

    /** Member-facing view. {@code enforced} is true only while the gateway actually applies it. */
    public record MemberPolicy(boolean enforced, List<String> allowedModels, long revision) {}

    public Policy read(String organizationId) {
        return db.query("select allowed_models,enabled,revision from organization_model_policies where organization_id=?",
                (rs, n) -> new Policy(rs.getBoolean(2), parse(rs.getString(1)), rs.getLong(3)),
                organizationId).stream().findFirst().orElse(new Policy(false, List.of(), 0));
    }

    public MemberPolicy member(String organizationId) {
        var policy = read(organizationId);
        return new MemberPolicy(policy.enabled(), policy.allowedModels(), policy.revision());
    }

    /** Unrestricted when disabled; otherwise the model must be in the non-empty allow-list. */
    public boolean allows(String organizationId, String model) {
        var policy = read(organizationId);
        return !policy.enabled() || policy.allowedModels().contains(model);
    }

    @Transactional
    public Policy replace(AuthService.Actor actor, Policy input) {
        if (input == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Model policy is required");
        var models = new LinkedHashSet<String>();
        for (var model : input.allowedModels() == null ? List.<String>of() : input.allowedModels()) {
            if (model == null || !MODEL.matcher(model).matches()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid model identifier");
            if (!models.add(model)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Duplicate model identifier");
        }
        if (models.size() > 200) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Too many models");
        if (input.enabled() && models.isEmpty()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "An enforced policy needs at least one model");
        String stored;
        try {
            stored = json.writeValueAsString(List.copyOf(models));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        if (input.revision() == 0) {
            try {
                db.update("insert into organization_model_policies(organization_id,allowed_models,enabled,revision) values (?,?,?,1)",
                        actor.organizationId(), stored, input.enabled());
            } catch (org.springframework.dao.DuplicateKeyException duplicate) {
                throw conflict();
            }
        } else if (db.update("update organization_model_policies set allowed_models=?,enabled=?,revision=revision+1 where organization_id=? and revision=?",
                stored, input.enabled(), actor.organizationId(), input.revision()) != 1) {
            throw conflict();
        }
        audit.audit(actor, "organization.model.policy.updated", actor.organizationId());
        return read(actor.organizationId());
    }

    private List<String> parse(String value) {
        try {
            return List.of(json.readValue(value, String[].class));
        } catch (Exception e) {
            throw new IllegalStateException("Invalid model policy storage");
        }
    }

    private static ResponseStatusException conflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "Model policy was changed");
    }
}
