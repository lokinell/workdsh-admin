-- One stored response per member-supplied Idempotency-Key so a retried write is not applied twice.
create table if not exists extension_idempotency (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 plugin varchar(64) not null,
 operation varchar(64) not null,
 idempotency_key varchar(128) not null,
 request_hash varchar(64) not null,
 response_json text not null,
 created_at bigint not null,
 primary key (organization_id,member_id,plugin,operation,idempotency_key)
);
