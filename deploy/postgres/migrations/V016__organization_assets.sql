create table if not exists organization_assets (
 id varchar(36) primary key,
 organization_id varchar(36) not null references organizations(id),
 name varchar(200) not null,
 media_type varchar(120) not null,
 size_bytes bigint not null,
 sha256 varchar(64) not null,
 content_base64 text not null,
 created_by varchar(36) not null,
 revision bigint not null default 1,
 created_at bigint not null,
 updated_at bigint not null,
 deleted_at bigint not null default 0
);
