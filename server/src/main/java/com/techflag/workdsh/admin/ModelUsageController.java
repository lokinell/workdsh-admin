package com.techflag.workdsh.admin;

import jakarta.servlet.http.HttpServletResponse;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Admin surface for model cost attribution, budgets and exports. */
@RestController
@RequestMapping("/api/admin/model-usage")
public class ModelUsageController {
    private final AuthService auth;
    private final ModelUsage usage;

    public ModelUsageController(AuthService auth, ModelUsage usage) {
        this.auth = auth;
        this.usage = usage;
    }

    public record Quotas(List<ModelUsage.Quota> quotas) {}

    private AuthService.Actor admin(String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        auth.requireAdmin(actor);
        return actor;
    }

    @GetMapping
    public List<ModelUsage.Usage> summary(@RequestHeader(value = "Authorization", required = false) String bearer) {
        return usage.summary(admin(bearer));
    }

    @GetMapping("/quotas")
    public Quotas quotas(@RequestHeader(value = "Authorization", required = false) String bearer) {
        return new Quotas(usage.quotas(admin(bearer)));
    }

    @PutMapping("/quotas")
    public Quotas replace(@RequestHeader(value = "Authorization", required = false) String bearer,
                          @RequestBody Quotas request) {
        var actor = admin(bearer);
        return new Quotas(usage.replace(actor, request == null ? null : request.quotas()));
    }

    @GetMapping("/export")
    public void export(@RequestHeader(value = "Authorization", required = false) String bearer,
                       HttpServletResponse response) {
        usage.exportCsv(admin(bearer), response);
    }
}
