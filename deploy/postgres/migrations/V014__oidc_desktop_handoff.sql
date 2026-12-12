-- One-time, short-lived exchange for a native/desktop SSO callback.
create table if not exists oidc_login_handoffs (
 handoff_hash varchar(64) primary key,
 organization_id varchar(36) not null,
 member_id varchar(36) not null,
 expires_at bigint not null
);
