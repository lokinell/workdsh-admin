package com.techflag.workdsh.admin;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Member-facing model usage and quota, scoped to the authenticated caller. */
@RestController
@RequestMapping("/api/member/model-usage")
public class MemberUsageController {
    private final AuthService auth;
    private final ModelUsage usage;

    public MemberUsageController(AuthService auth, ModelUsage usage) {
        this.auth = auth;
        this.usage = usage;
    }

    @GetMapping
    public ModelUsage.MemberUsage mine(@RequestHeader(value = "Authorization", required = false) String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        return usage.member(actor);
    }
}
