-- OIDC login configuration and one-time login state; SCIM uses a hashed bearer per organization.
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
