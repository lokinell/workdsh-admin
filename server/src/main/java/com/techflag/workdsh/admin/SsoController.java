package com.techflag.workdsh.admin;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Owner-facing SSO configuration: OIDC provider, group→role mapping and SCIM token. */
@RestController
@RequestMapping("/api/admin/organization/sso")
public class SsoController {
    private final AuthService auth;
    private final OidcLogin oidc;

    public SsoController(AuthService auth, OidcLogin oidc) {
        this.auth = auth;
        this.oidc = oidc;
    }

    private AuthService.Actor admin(String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        auth.requireAdmin(actor);
        return actor;
    }

    @GetMapping
    public OidcLogin.ProviderView view(@RequestHeader(value = "Authorization", required = false) String bearer) {
        return oidc.view(admin(bearer).organizationId());
    }

    @PutMapping
    public OidcLogin.ProviderView update(@RequestHeader(value = "Authorization", required = false) String bearer,
                                         @RequestBody OidcLogin.ProviderInput input) {
        return oidc.update(admin(bearer), input);
    }

    @PostMapping("/scim-token")
    public Map<String, String> rotate(@RequestHeader(value = "Authorization", required = false) String bearer) {
        return oidc.rotateScimToken(admin(bearer));
    }
}
