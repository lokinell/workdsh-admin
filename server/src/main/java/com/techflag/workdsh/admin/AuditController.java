package com.techflag.workdsh.admin;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import java.util.List;

/** Tamper-evident audit trail and the organization data-loss policy that gates synchronized text. */
@RestController
@RequestMapping("/api/admin")
public class AuditController {
    private final AuditLog log;
    private final DlpPolicies dlp;
    private final AuthService auth;
    private final ExtensionAuthorizations extensions;

    public AuditController(AuditLog log, DlpPolicies dlp, AuthService auth, ExtensionAuthorizations extensions,
                            List<ExtensionsController.Handler> handlers) {
        this.log = log;
        this.dlp = dlp;
        this.auth = auth;
        this.extensions = extensions;
        this.handlers = List.copyOf(handlers);
    }

    private final List<ExtensionsController.Handler> handlers;

    public record PruneRequest(long before) {}

    private AuthService.Actor admin(String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        auth.requireAdmin(actor);
        return actor;
    }

    private AuthService.Actor owner(String bearer) {
        var actor = admin(bearer);
        if (!actor.role().equals("OWNER")) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        return actor;
    }

    @GetMapping("/audit/integrity")
    public AuditLog.Integrity integrity(@RequestHeader(value="Authorization", required=false) String bearer) {
        return log.verify(admin(bearer).organizationId());
    }

    @GetMapping("/audit/export")
    public void export(@RequestHeader(value="Authorization", required=false) String bearer, HttpServletResponse response) {
        log.export(admin(bearer).organizationId(), response);
    }

    @PostMapping("/audit/prune")
    public AuditLog.Prune prune(@RequestHeader(value="Authorization", required=false) String bearer,
                                @RequestBody PruneRequest request) {
        return log.prune(owner(bearer), request.before());
    }

    @GetMapping("/extensions")
    public List<ExtensionAuthorizations.Plugin> plugins(@RequestHeader(value="Authorization", required=false) String bearer) {
        return extensions.list(admin(bearer).organizationId(), handlers);
    }

    @PatchMapping("/extensions/{plugin}")
    public ExtensionAuthorizations.Plugin toggle(@RequestHeader(value="Authorization", required=false) String bearer,
                                                 @PathVariable String plugin,
                                                 @RequestBody ExtensionAuthorizations.Change change) {
        return extensions.change(admin(bearer), plugin, change);
    }

    @GetMapping("/dlp")
    public DlpPolicies.Policy policy(@RequestHeader(value="Authorization", required=false) String bearer) {
        return dlp.read(admin(bearer).organizationId());
    }

    @PutMapping("/dlp")
    public DlpPolicies.Policy update(@RequestHeader(value="Authorization", required=false) String bearer,
                                     @RequestBody DlpPolicies.Policy policy) {
        return dlp.update(admin(bearer), policy);
    }
}
