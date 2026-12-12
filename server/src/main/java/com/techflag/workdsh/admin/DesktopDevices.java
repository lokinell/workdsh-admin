package com.techflag.workdsh.admin;

import java.util.List;
import java.util.regex.Pattern;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Desktop device registry for the visible-text channel.
 *
 * <p>A device is the logical writer named by a member's Desktop client. It is
 * registered on first sync and stamped on every accepted sync, so the admin
 * surface can answer "which machines hold this member's synchronized text" and
 * can revoke one immediately. Directory isolation on the client is not a
 * security boundary; this registry is.
 */
@Service
public class DesktopDevices {
    static final Pattern NAME = Pattern.compile("[^\\p{Cntrl}]{1,64}");

    private final JdbcTemplate db;
    private final AuthService auth;

    public DesktopDevices(JdbcTemplate db, AuthService auth) {
        this.db = db;
        this.auth = auth;
    }

    public record Device(String memberId, String memberName, String deviceId, String name,
                         long createdAt, long lastSeenAt, boolean revoked) {}

    public record Rename(String name) {}

    /** Registers the device on first use and refuses a revoked one before any body is stored. */
    void require(String organizationId, String memberId, String deviceId) {
        long now = System.currentTimeMillis();
        if (db.update("update member_desktop_devices set last_seen_at=? where organization_id=? and member_id=? and device_id=?",
                now, organizationId, memberId, deviceId) == 0) {
            try {
                db.update("insert into member_desktop_devices(organization_id,member_id,device_id,name,created_at,last_seen_at,revoked_at) values (?,?,?,null,?,?,0)",
                        organizationId, memberId, deviceId, now, now);
            } catch (DuplicateKeyException raced) {
                db.update("update member_desktop_devices set last_seen_at=? where organization_id=? and member_id=? and device_id=?",
                        now, organizationId, memberId, deviceId);
            }
        }
        Long revoked = db.queryForObject("select count(*) from member_desktop_devices where organization_id=? and member_id=? and device_id=? and revoked_at<>0",
                Long.class, organizationId, memberId, deviceId);
        if (revoked != null && revoked > 0) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Desktop device was revoked");
        }
    }

    /** Revocation is permanent for that logical device ID and keeps the audit history intact. */
    void revokeAll(String organizationId, String memberId) {
        db.update("update member_desktop_devices set revoked_at=? where organization_id=? and member_id=? and revoked_at=0",
                System.currentTimeMillis(), organizationId, memberId);
    }

    public List<Device> list(AuthService.Actor actor) {
        admin(actor);
        return db.query("select d.member_id,m.display_name,d.device_id,d.name,d.created_at,d.last_seen_at,d.revoked_at from member_desktop_devices d join members m on m.id=d.member_id where d.organization_id=? order by d.last_seen_at desc",
                (rs, n) -> new Device(rs.getString(1), rs.getString(2), rs.getString(3),
                        rs.getString(4) == null ? rs.getString(3) : rs.getString(4),
                        rs.getLong(5), rs.getLong(6), rs.getLong(7) != 0), actor.organizationId());
    }

    public Device rename(AuthService.Actor actor, String memberId, String deviceId, String name) {
        admin(actor);
        if (name == null || !NAME.matcher(name).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid device name");
        }
        if (db.update("update member_desktop_devices set name=? where organization_id=? and member_id=? and device_id=?",
                name.trim(), actor.organizationId(), memberId, deviceId) != 1) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown device");
        }
        audit(actor, "device.renamed", memberId + ":" + deviceId);
        return single(actor, memberId, deviceId);
    }

    public Device revoke(AuthService.Actor actor, String memberId, String deviceId) {
        admin(actor);
        if (db.update("update member_desktop_devices set revoked_at=? where organization_id=? and member_id=? and device_id=? and revoked_at=0",
                System.currentTimeMillis(), actor.organizationId(), memberId, deviceId) != 1) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown device");
        }
        audit(actor, "device.revoked", memberId + ":" + deviceId);
        return single(actor, memberId, deviceId);
    }

    private Device single(AuthService.Actor actor, String memberId, String deviceId) {
        return list(actor).stream()
                .filter(d -> d.memberId().equals(memberId) && d.deviceId().equals(deviceId))
                .findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown device"));
    }

    private void admin(AuthService.Actor actor) {
        auth.requireReady(actor);
        auth.requireAdmin(actor);
    }

    private void audit(AuthService.Actor actor, String action, String key) {
        // audit_events.target_id is a 36-character column; member:device keys are longer.
        db.update("insert into audit_events(id,organization_id,actor_id,action,target_id,occurred_at) values (?,?,?,?,?,?)",
                java.util.UUID.randomUUID().toString(), actor.organizationId(), actor.id(), action,
                java.util.UUID.nameUUIDFromBytes((actor.organizationId() + ":" + key).getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString(),
                java.sql.Timestamp.from(java.time.Instant.now()));
    }
}
