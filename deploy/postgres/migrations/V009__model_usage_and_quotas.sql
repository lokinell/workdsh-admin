-- Per-request model usage for member/project cost attribution plus quotas.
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
