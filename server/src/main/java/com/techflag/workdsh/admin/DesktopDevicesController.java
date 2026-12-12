package com.techflag.workdsh.admin;

import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Admin surface for the Desktop devices that hold organization-visible text. */
@RestController
@RequestMapping("/api/admin/devices")
public class DesktopDevicesController {
    private final AuthService auth;
    private final DesktopDevices devices;

    public DesktopDevicesController(AuthService auth, DesktopDevices devices) {
        this.auth = auth;
        this.devices = devices;
    }

    private AuthService.Actor admin(String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        auth.requireAdmin(actor);
        return actor;
    }

    @GetMapping
    public List<DesktopDevices.Device> list(@RequestHeader(value = "Authorization", required = false) String bearer) {
        return devices.list(admin(bearer));
    }

    @PatchMapping("/{memberId}/{deviceId}")
    public DesktopDevices.Device rename(@RequestHeader(value = "Authorization", required = false) String bearer,
                                        @PathVariable String memberId, @PathVariable String deviceId,
                                        @RequestBody DesktopDevices.Rename request) {
        return devices.rename(admin(bearer), memberId, deviceId, request == null ? null : request.name());
    }

    @PostMapping("/{memberId}/{deviceId}/revoke")
    public DesktopDevices.Device revoke(@RequestHeader(value = "Authorization", required = false) String bearer,
                                        @PathVariable String memberId, @PathVariable String deviceId) {
        return devices.revoke(admin(bearer), memberId, deviceId);
    }
}
