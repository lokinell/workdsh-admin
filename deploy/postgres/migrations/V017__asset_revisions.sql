create table if not exists organization_asset_revisions (
 asset_id varchar(36) not null,
 revision bigint not null,
 media_type varchar(120) not null,
 size_bytes bigint not null,
 sha256 varchar(64) not null,
 content_base64 text not null,
 created_by varchar(36) not null,
 created_at bigint not null,
 primary key (asset_id,revision)
);
