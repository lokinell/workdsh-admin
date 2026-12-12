create table if not exists organizations (
  id varchar(36) primary key,
  name varchar(160) not null
);
create table if not exists members (
  id varchar(36) primary key,
  organization_id varchar(36) not null,
  email varchar(254) not null unique,
  display_name varchar(120) not null,
  role varchar(16) not null,
  password_hash varchar(100) not null,
  must_change_password boolean not null,
  active boolean not null,
  revision integer not null,
 foreign key (organization_id) references organizations(id)
);
create table if not exists auth_sessions (
  token_hash varchar(64) primary key,
  member_id varchar(36) not null,
  expires_at timestamp not null,
 foreign key (member_id) references members(id)
);
create table if not exists audit_events (
  id varchar(36) primary key,
  organization_id varchar(36) not null,
  actor_id varchar(36) not null,
  action varchar(80) not null,
  target_id varchar(36),
  occurred_at timestamp not null
);
create table if not exists collaboration_handoffs (
  id varchar(36) primary key,
  organization_id varchar(36) not null,
  sender_id varchar(36) not null,
  recipient_id varchar(36) not null,
  request_key varchar(128) not null,
  summary varchar(2000) not null,
  status varchar(16) not null,
  resolution varchar(2000),
  created_at timestamp not null,
  completed_at timestamp,
  unique(sender_id, request_key),
 foreign key (organization_id) references organizations(id),
 foreign key (sender_id) references members(id),
 foreign key (recipient_id) references members(id)
);
create index collaboration_handoff_inbox on collaboration_handoffs(organization_id,recipient_id,status,created_at);
create table if not exists collaboration_messages (
  id varchar(36) primary key,
  handoff_id varchar(36) not null,
  organization_id varchar(36) not null,
  author_id varchar(36) not null,
  request_key varchar(128) not null,
  content varchar(2000) not null,
  created_at timestamp not null,
  unique(handoff_id,author_id,request_key),
 foreign key (handoff_id) references collaboration_handoffs(id),
 foreign key (organization_id) references organizations(id),
 foreign key (author_id) references members(id)
);
create index collaboration_messages_thread on collaboration_messages(handoff_id,created_at);

create table if not exists collaboration_notifications (
  id varchar(36) primary key,
  organization_id varchar(36) not null,
  recipient_id varchar(36) not null,
  author_id varchar(36) not null,
  handoff_id varchar(36) not null,
  kind varchar(24) not null,
  preview varchar(240) not null,
  created_at timestamp not null,
  read_at timestamp,
 foreign key (organization_id) references organizations(id),
 foreign key (recipient_id) references members(id),
 foreign key (author_id) references members(id),
 foreign key (handoff_id) references collaboration_handoffs(id)
);
create index collaboration_notifications_member on collaboration_notifications(organization_id,recipient_id,read_at,created_at);

create table if not exists collaboration_materials (
  handoff_id varchar(36) primary key,
  payload longtext not null,
 foreign key (handoff_id) references collaboration_handoffs(id)
);

create table if not exists departments (
 id varchar(36) primary key,
 organization_id varchar(36) not null,
 parent_id varchar(36),
 name varchar(64) not null,
 revision integer not null default 1,
 foreign key (organization_id) references organizations(id)
);
create table if not exists member_profiles (
 member_id varchar(36) primary key,
 organization_id varchar(36) not null,
 department_id varchar(36),
 username varchar(64) unique,
 employee_number varchar(64),
 job_title varchar(64),
 foreign key (member_id) references members(id),
 foreign key (organization_id) references organizations(id)
);
create table if not exists organization_policies (
 organization_id varchar(36) primary key,
 directory_scope varchar(24) not null default 'ORGANIZATION',
 sharing_enabled boolean not null default true,
 revision integer not null default 1,
 foreign key (organization_id) references organizations(id)
);

-- When enabled, the model gateway refuses any model outside allowed_models.
create table if not exists organization_model_policies (
 organization_id varchar(36) primary key,
 allowed_models text not null,
 enabled boolean not null default false,
 revision bigint not null default 1,
 foreign key (organization_id) references organizations(id)
);

create table if not exists organization_assets (
 id varchar(36) primary key,
 organization_id varchar(36) not null,
 name varchar(200) not null,
 media_type varchar(120) not null,
 size_bytes bigint not null,
 sha256 varchar(64) not null,
 content_base64 longtext not null,
 created_by varchar(36) not null,
 revision bigint not null default 1,
 created_at bigint not null,
 updated_at bigint not null,
 deleted_at bigint not null default 0,
 foreign key (organization_id) references organizations(id)
);

create table if not exists organization_asset_revisions (
 asset_id varchar(36) not null,
 revision bigint not null,
 media_type varchar(120) not null,
 size_bytes bigint not null,
 sha256 varchar(64) not null,
 content_base64 longtext not null,
 created_by varchar(36) not null,
 created_at bigint not null,
 primary key (asset_id,revision)
);

create table if not exists member_secrets (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 credential_ref varchar(128) character set ascii collate ascii_bin not null,
 encrypted_value text not null,
 primary key (organization_id,member_id,credential_ref),
 foreign key (organization_id) references organizations(id),
 foreign key (member_id) references members(id)
);

create table if not exists member_secret_records (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 record_key varchar(255) character set ascii collate ascii_bin not null,
 revision bigint not null,
 kind varchar(16),
 encrypted_value longtext,
 primary key (organization_id,member_id,record_key),
 foreign key (organization_id) references organizations(id),
 foreign key (member_id) references members(id)
);

create table if not exists server_transport_records (
 record_key varchar(128) primary key,
 revision bigint not null,
 encrypted_value longtext not null
);


create table if not exists organization_model_gateway (organization_id varchar(128) primary key, access_hash varchar(64) not null unique);

create table if not exists organization_model_providers (organization_id varchar(128) primary key, revision bigint not null, providers_json text not null);

create table if not exists organization_model_gateway_keys (organization_id varchar(128) primary key, encrypted_key text not null);

-- Client-submitted Desktop visible text has its own immutable namespace.
create table if not exists member_desktop_body_sessions (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 client_session_id varchar(128) character set ascii collate ascii_bin not null,
 device_id varchar(128) character set ascii collate ascii_bin not null,
 server_session_id varchar(128) character set ascii collate ascii_bin not null,
 created_at bigint not null,
 revision bigint not null default 0,
 record_count bigint not null default 0,
 deleted_at bigint not null default 0,
 primary key (organization_id,member_id,client_session_id),
 unique (organization_id,member_id,server_session_id),
 foreign key (organization_id) references organizations(id),
 foreign key (member_id) references members(id)
);
create table if not exists member_desktop_body_records (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 client_session_id varchar(128) character set ascii collate ascii_bin not null,
 record_seq bigint not null,
 record_id varchar(128) character set ascii collate ascii_bin not null,
 role varchar(16) not null,
 body_text longtext not null,
 received_at bigint not null,
 primary key (organization_id,member_id,client_session_id,record_seq),
 unique (organization_id,member_id,client_session_id,record_id),
 foreign key (organization_id,member_id,client_session_id) references member_desktop_body_sessions(organization_id,member_id,client_session_id)
);
create table if not exists member_desktop_body_receipts (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 client_session_id varchar(128) character set ascii collate ascii_bin not null,
 request_id varchar(128) character set ascii collate ascii_bin not null,
 revision bigint not null,
 payload_hash varchar(64) not null,
 record_count bigint not null,
 primary key (organization_id,member_id,client_session_id,request_id),
 unique (organization_id,member_id,client_session_id,revision),
 foreign key (organization_id,member_id,client_session_id) references member_desktop_body_sessions(organization_id,member_id,client_session_id)
);

create table if not exists extension_idempotency (
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 plugin varchar(64) not null,
 operation varchar(64) not null,
 idempotency_key varchar(128) not null,
 request_hash varchar(64) not null,
 response_json longtext not null,
 created_at bigint not null,
 primary key (organization_id,member_id,plugin,operation,idempotency_key)
);

create table if not exists model_usage_quotas (
 organization_id varchar(36) not null,
 scope varchar(16) not null,
 scope_id varchar(128) not null,
 token_limit bigint,
 request_limit bigint,
 revision bigint not null default 1,
 primary key (organization_id,scope,scope_id)
);
create table if not exists model_gateway_usage (
 id varchar(36) primary key,
 organization_id varchar(36) not null,
 member_id varchar(36),
 project varchar(64) not null,
 provider varchar(64) not null,
 model varchar(128) not null,
 protocol varchar(32) not null,
 request_key varchar(128),
 prompt_tokens bigint,
 completion_tokens bigint,
 total_tokens bigint,
 metric_source varchar(16) not null,
 occurred_at bigint not null,
 unique (organization_id,request_key)
);

create table if not exists organization_identity_providers (
 organization_id varchar(36) primary key references organizations(id),
 issuer varchar(512) not null,
 client_id varchar(256) not null,
 client_secret text not null,
 scim_token_hash varchar(64) not null,
 group_role_mappings text not null,
 revision bigint not null default 1
);
create table if not exists oidc_login_states (
 state_hash varchar(64) primary key,
 organization_id varchar(36) not null,
 redirect_uri varchar(512) not null,
 nonce varchar(128) not null,
 expires_at bigint not null
);

-- One-time, short-lived exchange for a native/desktop SSO callback.
create table if not exists oidc_login_handoffs (
 handoff_hash varchar(64) primary key,
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 expires_at bigint not null
);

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

-- A plugin with no row is enabled, so this table only records explicit switches.
create table if not exists extension_authorizations (
 organization_id varchar(36) not null references organizations(id),
 plugin varchar(64) not null,
 enabled boolean not null,
 revision bigint not null default 1,
 primary key (organization_id,plugin)
);
