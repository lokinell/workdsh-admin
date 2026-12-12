# 业务扩展接口（/api/extensions）

企业 Desktop 的独立业务插件通过 `workdshEnterprise.request()` 调用后台，不需要读取成员 Token。Desktop Main 把请求转发到：

```
GET  /api/extensions/{plugin}/{operation}
POST /api/extensions/{plugin}/{operation}
```

`plugin` 与 `operation` 必须匹配 `^[a-z][a-z0-9-]{0,63}$`。只接受 GET/POST；GET 不携带请求体。

## 认证与授权

- 必须携带成员登录 Bearer；`AuthService.actor` 在每次请求校验会话、成员状态与强制改密。
- 控制器只负责成员认证与分发，**不会**把任意路径代理到上游。
- 业务权限由注册的处理器按 `AuthService.Actor` 自行检查；不要用插件名、客户端传入的组织 ID 或角色作为授权依据。
- 组织可以在管理后台「扩展授权」按插件开关。停用后该插件的所有操作在建处理器之前返回 403 `Extension is disabled for this organization`；没有记录的插件默认启用。
- 每次成功调用写入 `audit_events`，动作名为 `extension.<plugin>.<operation>`。开关本身写入 `extension.plugin.enabled` / `extension.plugin.disabled`。
- 请求体上限 8 MiB。写操作如需重试，请由处理器实现幂等键。

## 注册处理器

在服务端显式注册 `ExtensionsController.Handler` Bean：

```java
@Bean
ExtensionsController.Handler reportsList() {
    return new ExtensionsController.Handler() {
        public String plugin() { return "reports"; }
        public String operation() { return "list"; }
        public Object handle(AuthService.Actor actor, JsonNode body) {
            // 在这里按 actor.organizationId()/id() 校验业务权限。
            return Map.of("items", List.of());
        }
    };
}
```

未注册的 `plugin/operation` 返回 404。新增业务接口是服务端代码变更，不是后台配置项。

## 约定

- 处理器返回的对象会原样序列化为 JSON 响应。
- 不在响应中返回成员 Token、内部模型 Key 或其他凭据。
- 长耗时任务应返回任务标识并由后台异步完成；本接口不承诺超过请求超时的长时间执行。
- 处理器异常会转为 5xx，响应不包含堆栈或内部路径。
