-- When enabled, the model gateway refuses any model outside allowed_models.
create table if not exists organization_model_policies (
 organization_id varchar(36) primary key references organizations(id),
 allowed_models text not null,
 enabled boolean not null default false,
 revision bigint not null default 1
);
