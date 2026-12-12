-- Hash-chained audit evidence and organization data-loss terms.
-- audit_events stays the query index; audit_chain is the verifiable record.

-- Tamper-evident audit evidence: one hash-chained row per audit event.
create table if not exists audit_chain (
 organization_id varchar(36) not null,
 sequence bigint not null,
 event_id varchar(36) not null,
 actor_id varchar(36) not null,
 action varchar(80) not null,
 target_id varchar(36),
 occurred_at bigint not null,
 previous_hash varchar(64) not null,
 hash varchar(64) not null,
 primary key (organization_id,sequence)
);

-- Organization data-loss terms; a matching visible-text record is refused before storage.
create table if not exists organization_dlp_policies (
 organization_id varchar(36) primary key references organizations(id),
 terms_json text not null,
 retention_days integer not null default 365,
 revision bigint not null default 1
);

-- Retention cutoffs: the hash a pruned chain continues from, so verification survives cleanup.
create table if not exists audit_retention_checkpoints (
 organization_id varchar(36) not null,
 sequence bigint not null,
 hash varchar(64) not null,
 pruned_at bigint not null,
 primary key (organization_id,sequence)
);
