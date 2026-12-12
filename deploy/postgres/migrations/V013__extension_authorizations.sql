-- A plugin with no row is enabled, so this table only records explicit switches.
create table if not exists extension_authorizations (
 organization_id varchar(36) not null references organizations(id),
 plugin varchar(64) not null,
 enabled boolean not null,
 revision bigint not null default 1,
 primary key (organization_id,plugin)
);
