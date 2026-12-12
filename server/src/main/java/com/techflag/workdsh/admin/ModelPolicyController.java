package com.techflag.workdsh.admin;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/** Owner/admin model allow-list plus the member-facing view. */
@RestController
public class ModelPolicyController {
    private final AuthService auth;
    private final ModelPolicy policy;

    public ModelPolicyController(AuthService auth, ModelPolicy policy) {
        this.auth = auth;
        this.policy = policy;
    }

    private AuthService.Actor admin(String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        auth.requireAdmin(actor);
        return actor;
    }

    @GetMapping("/api/admin/organization/model-policy")
    public ModelPolicy.Policy view(@RequestHeader(value = "Authorization", required = false) String bearer) {
        return policy.read(admin(bearer).organizationId());
    }

    @PutMapping("/api/admin/organization/model-policy")
    public ModelPolicy.Policy update(@RequestHeader(value = "Authorization", required = false) String bearer,
                                     @RequestBody ModelPolicy.Policy input) {
        return policy.replace(admin(bearer), input);
    }

    @GetMapping("/api/member/model-policy")
    public ModelPolicy.MemberPolicy mine(@RequestHeader(value = "Authorization", required = false) String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        return policy.member(actor.organizationId());
    }
}
