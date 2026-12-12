package com.techflag.workdsh.admin;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Organization-shared asset metadata and bytes; every member sees only their organization. */
@RestController
@RequestMapping("/api/member/assets")
public class OrganizationAssetsController {
    private static final int MAX_BYTES = 5 * 1024 * 1024;
    private final AuthService auth;
    private final JdbcTemplate db;
    private final MemberController audit;

    public OrganizationAssetsController(AuthService auth, JdbcTemplate db, MemberController audit) {
        this.auth = auth;
        this.db = db;
        this.audit = audit;
    }

    public record Summary(String id, String name, String mediaType, long size, String sha256, String createdBy, long revision, long updatedAt) {}
    public record Upload(String name, String mediaType, String base64, String id, Long expectedRevision) {}
    public record Content(String id, String name, String mediaType, String base64, long revision) {}
    public record RevisionSummary(long revision, String mediaType, long size, String sha256, String createdBy, long createdAt) {}

    private AuthService.Actor member(String bearer) {
        var actor = auth.actor(bearer);
        auth.requireReady(actor);
        return actor;
    }

    @GetMapping
    public List<Summary> list(@RequestHeader(value = "Authorization", required = false) String bearer) {
        var actor = member(bearer);
        return db.query("select id,name,media_type,size_bytes,sha256,created_by,revision,updated_at from organization_assets where organization_id=? and deleted_at=0 order by updated_at desc limit 500",
                (rs, n) -> new Summary(rs.getString(1), rs.getString(2), rs.getString(3), rs.getLong(4),
                        rs.getString(5), rs.getString(6), rs.getLong(7), rs.getLong(8)), actor.organizationId());
    }

    @PostMapping
    public Summary upload(@RequestHeader(value = "Authorization", required = false) String bearer, @RequestBody Upload input) {
        var actor = member(bearer);
        String name = input == null || input.name() == null ? "" : input.name().trim();
        String mediaType = input == null || input.mediaType() == null ? "" : input.mediaType().trim();
        if (name.isEmpty() || name.length() > 200) throw bad("Invalid asset name");
        if (mediaType.isEmpty() || mediaType.length() > 120) throw bad("Invalid media type");
        if (input.base64() == null || input.base64().isEmpty() || input.base64().length() % 4 != 0
                || !input.base64().matches("[A-Za-z0-9+/=]+")) throw bad("Invalid asset content");
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(input.base64());
        } catch (IllegalArgumentException e) {
            throw bad("Invalid asset content");
        }
        if (bytes.length == 0 || bytes.length > MAX_BYTES) throw bad("Asset exceeds the 5 MiB limit");
        long now = System.currentTimeMillis();
        String sha = sha256(bytes);
        if (input.id() != null && !input.id().isBlank()) {
            if (input.expectedRevision() == null) throw bad("expectedRevision is required to replace an asset");
            var creator = db.queryForList("select created_by from organization_assets where id=? and organization_id=? and deleted_at=0",
                    String.class, input.id(), actor.organizationId());
            if (creator.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Asset not found");
            int updated = db.update("update organization_assets set name=?,media_type=?,size_bytes=?,sha256=?,content_base64=?,revision=revision+1,updated_at=? where id=? and organization_id=? and deleted_at=0 and revision=?",
                    name, mediaType, bytes.length, sha, input.base64(), now, input.id(), actor.organizationId(), input.expectedRevision());
            if (updated != 1) throw new ResponseStatusException(HttpStatus.CONFLICT, "Asset was changed or does not exist");
            recordRevision(input.id(), input.expectedRevision() + 1, mediaType, bytes.length, sha, input.base64(), actor.id(), now);
            audit.audit(actor, "organization.asset.updated", input.id());
            return new Summary(input.id(), name, mediaType, bytes.length, sha, creator.get(0), input.expectedRevision() + 1, now);
        }
        String id = UUID.randomUUID().toString();
        db.update("insert into organization_assets(id,organization_id,name,media_type,size_bytes,sha256,content_base64,created_by,revision,created_at,updated_at,deleted_at) values (?,?,?,?,?,?,?,?,1,?,?,0)",
                id, actor.organizationId(), name, mediaType, bytes.length, sha, input.base64(), actor.id(), now, now);
        recordRevision(id, 1, mediaType, bytes.length, sha, input.base64(), actor.id(), now);
        audit.audit(actor, "organization.asset.uploaded", id);
        return new Summary(id, name, mediaType, bytes.length, sha, actor.id(), 1, now);
    }

    @GetMapping("/{id}")
    public Content download(@RequestHeader(value = "Authorization", required = false) String bearer, @PathVariable String id) {
        var actor = member(bearer);
        return db.query("select id,name,media_type,content_base64,revision from organization_assets where id=? and organization_id=? and deleted_at=0",
                (rs, n) -> new Content(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getLong(5)),
                id, actor.organizationId()).stream().findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Asset not found"));
    }

    @GetMapping("/{id}/revisions")
    public List<RevisionSummary> revisions(@RequestHeader(value = "Authorization", required = false) String bearer, @PathVariable String id) {
        var actor = member(bearer);
        Integer exists = db.queryForObject("select count(*) from organization_assets where id=? and organization_id=? and deleted_at=0",
                Integer.class, id, actor.organizationId());
        if (exists == null || exists == 0) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Asset not found");
        return db.query("select r.revision,r.media_type,r.size_bytes,r.sha256,r.created_by,r.created_at from organization_asset_revisions r join organization_assets a on a.id=r.asset_id where r.asset_id=? and a.organization_id=? and a.deleted_at=0 order by r.revision desc",
                (rs, n) -> new RevisionSummary(rs.getLong(1), rs.getString(2), rs.getLong(3), rs.getString(4), rs.getString(5), rs.getLong(6)),
                id, actor.organizationId());
    }

    @GetMapping("/{id}/revisions/{revision}")
    public Content revision(@RequestHeader(value = "Authorization", required = false) String bearer, @PathVariable String id, @PathVariable long revision) {
        var actor = member(bearer);
        return db.query("select a.id,a.name,r.media_type,r.content_base64,r.revision from organization_asset_revisions r join organization_assets a on a.id=r.asset_id where r.asset_id=? and r.revision=? and a.organization_id=? and a.deleted_at=0",
                (rs, n) -> new Content(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getLong(5)),
                id, revision, actor.organizationId()).stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Asset revision not found"));
    }

    @DeleteMapping("/{id}")
    public void delete(@RequestHeader(value = "Authorization", required = false) String bearer, @PathVariable String id) {
        var actor = member(bearer);
        var rows = db.query("select created_by from organization_assets where id=? and organization_id=? and deleted_at=0",
                (rs, n) -> rs.getString(1), id, actor.organizationId());
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Asset not found");
        if (!actor.admin() && !rows.get(0).equals(actor.id())) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only the uploader or an admin may delete");
        db.update("update organization_assets set deleted_at=?,updated_at=?,revision=revision+1 where id=? and organization_id=?",
                System.currentTimeMillis(), System.currentTimeMillis(), id, actor.organizationId());
        audit.audit(actor, "organization.asset.deleted", id);
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void recordRevision(String assetId, long revision, String mediaType, int size, String sha, String base64, String createdBy, long now) {
        db.update("insert into organization_asset_revisions(asset_id,revision,media_type,size_bytes,sha256,content_base64,created_by,created_at) values (?,?,?,?,?,?,?,?)",
                assetId, revision, mediaType, size, sha, base64, createdBy, now);
    }

    private static ResponseStatusException bad(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
