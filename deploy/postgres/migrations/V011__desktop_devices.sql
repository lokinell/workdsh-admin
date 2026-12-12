-- Desktop device registry: tracks which logical clients hold synchronized text
-- and makes a device revocation effective on the next sync.

create table if not exists member_desktop_devices (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 device_id varchar(128) not null,
 name varchar(64),
 created_at bigint not null,
 last_seen_at bigint not null,
 revoked_at bigint not null default 0,
 primary key (organization_id,member_id,device_id)
);
