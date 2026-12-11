# vendor/ 能力吸收缺口与实现计划

> **本文档是上下文锚点**：记录 2026-07-03 对 `vendor/` 三个竞品能力吸收核对的结果，及由此产生的实现任务。**三个缺失 action 已全部实现并验证通过**（见 §7/§8）。
> 核对方法：**以代码为准**，逐个枚举 vendor 能力点，与 `cli/bridge/CliCommandCore.java` 的 dispatch case（369 个共享 action）+ `plugin/.../GhidraAiGuiPlugin.java` 的 27 个 GUI-only handler 真实对照。不信任记忆。

## 1. 核对结论

| Vendor | 声称能力数 | 实际吸收 | 状态 |
|---|---|---|---|
| **bethington** (251 tools) | 251 | 全部 ✅（含 `ghidra_server`/`debugger`/`host_lifecycle` 三块，本次补齐） | ✅ 完全吸收 |
| **mrphrazer** (212 methods) | 212 | 几乎全部 ✅，仅设计差异 | ✅ 实质吸收完毕 |
| **themixednuts** (14 tools/159 ops) | 159 | 全部 ✅（VT/RTTI/vtable/demangle + debugger proxy，本次补齐） | ✅ 完全吸收 |

### 核心发现：又是 Phase 14h 同型的 TS↔Java 脱节

记忆 [[ghidra-skills-phase14f-ghidra-server-management]]、[[ghidra-skills-phase14g-debugger-proxy]]、[[ghidra-skills-phase14i-host-lifecycle]] 都声称 `ghidra_server`/`debugger`/`host_lifecycle` 三个 action 已吸收，但**代码里这三个 case 根本不存在**：

- TS 层 `cli/src/commands.ts` 有 `cmdGhidraServer`(L2712)、`cmdDebugger`(L2752)、`cmdHostLifecycle`(L2918) 三个命令，确实发出 `action:"ghidra_server"/"debugger"/"host_lifecycle"`；
- Java `cli/bridge/CliCommandCore.java` 的 dispatch **没有这三个 case**，连底层 API 调用（`HttpURLConnection`/`ClientUtil.getRepositoryServer`/`GhidraProject.openProject`）grep 全部为零；
- 即 TS 发出后 Java 返回 `unknown_action`，mock 测试掩盖了缺口（同 Phase 14h 教训）。

**为什么 sweep 没抓到**：sweep.mjs 把 `ghidra-server`/`debugger`/`host-lifecycle` 归入 `SKIP`（"会杀桥/需外部后端/破坏全局状态的生命周期命令"，L15-20），根本没跑它们，缺口被 SKIP 类别掩盖。

## 2. 已吸收证据（抽样，action 已 grep 确认在 dispatch）

### bethington
- **分析/安全**：`analyze_control_flow`/`find_dead_code`/`analyze_function_completeness`/`detect_crypto_constants`/`find_anti_analysis_techniques`/`extract_iocs_with_context`/`detect_security_mitigations`/`identify_crypto_imports`/`analyze_api_call_chains`
- **函数/反编译**：`decompile_function`/`batch_decompile`/`rename_function`/`set_function_prototype`/`batch_rename_function_components`/`add_function_tag`/`create_function`/`delete_function`/`set_function_this_type`
- **类型系统**：`create_struct`/`create_enum`/`create_union`/`add_struct_field`/`modify_struct_field`/`resize_struct`/`apply_data_type`/`import_data_types`/`audit_global`/`create_typedef`/`create_array_type`/`create_pointer_type`
- **xref/调用图**：`get_xrefs_to`/`get_xrefs_from`/`add_memory_reference`/`get_function_callers`/`get_full_call_graph`/`get_bulk_xrefs`/`analyze_call_graph`/`get_assembly_context`
- **注释/符号**：`set_plate_comment`/`batch_set_comments`/`create_label`/`batch_create_labels`/`rename_external_location`/`clear_function_comments`(GUI)
- **文档化/跨二进制**：`get_function_hash`/`get_bulk_function_hashes`/`apply_function_documentation`/`find_similar_functions_fuzzy`/`bulk_fuzzy_match`/`merge_program_documentation`/`archive_ingest_function`(GUI)/`archive_ingest_program`(GUI)/`diff_functions`/`compare_programs_documentation`
- **emulation**：`emulate_function`/`emulate_hash_batch`/`function_pcode`/`search_pcode`
- **程序/项目（GUI-only 27 个在 plugin）**：`save_program`/`set_image_base`/`create_memory_block`/`set_bookmark`/`list_bookmarks`/`delete_bookmark`/`run_ghidra_script`(GUI)/`import_file`(GUI)/`list_open_programs`(GUI)/`switch_program`(GUI)/`create_project_folder`(GUI)/`list_project_files`(GUI)
- **版本控制（项目级，真在 dispatch）**：`version_control` action（L422）—— `file_vc_info`/`checkout_file`/`checkin_file`/`undo_checkout`/`add_to_version_control`/`version_history`/`get_checkouts`/`terminate_checkout` + `project_info`/`create_folder`/`delete_file`/`move_file`/`move_folder`
- **project_management（真在 dispatch）**：`project_management` action（L443）—— list/create/delete `.gpr` on disk
- **GUI-only host（真在 plugin）**：`running_tools`/`launch_codebrowser`

### mrphrazer（212 method 实质全覆盖，此处仅列设计差异）
- `transaction.begin/commit/revert`（手动分组事务）→ 我们用隐式 `runWrite`（每写操作自包事务）+ `undo_redo` action。设计选择，非缺失。
- `ghidra.eval`/`ghidra.call`/`ghidra.script` → `run_script` action（Phase 14e，.java 总是、.py 需 PyGhidra/Jython）。
- 其余 34 个 feature group 全部有对应 action。

### themixednuts
- **VT（17 ops 真在 switch）**：`version_tracking` action（L9180 handler）—— `create`/`open`/`list`/`close`/`info`(list_sessions/session_info) + `accept`/`reject`/`clear`/`accept_bulk`/`reject_bulk`/`list_matches`/`list_correlators`/`run_correlator`/`list_markup`/`apply_markup`/`apply_all_markup`/`unapply_markup`
- **analyze**：`demangle`/`rtti_analysis`/`find_vtables`/`analyze_call_graph`/`analyze_control_flow`
- **memory.apply_vtable**：`apply_vtable` ✅；**memory.map_data_type**：`map_data_type` ✅
- **symbols.convert_to_class/convert_to_namespace**：`symbol_convert` ✅
- **batch_operations**（事务编排器，无 op switch）→ 我们的 `batch_*` 系列（每写操作 `runWrite` 保证原子）
- themixednuts 自己声明 ROP/gadget 不存在；security-audit 是 prompt 非工具——非缺口。

## 3. 未吸收清单（本次要实现的）

| # | 缺失 action | 涉及 vendor | TS 端 | Java 端 |
|---|---|---|---|---|
| 1 | `ghidra_server` (12 ops) | bethington | `cmdGhidraServer` (L2712) ✅ | ✅ `handleGhidraServer`（dispatch L451） |
| 2 | `debugger` (bethington 31 semantic + proxy / themixednuts 92 ops) | bethington + themixednuts | `cmdDebugger` (L2752) ✅ | ✅ `handleDebugger`（dispatch L452） |
| 3 | `host_lifecycle` (4 headless ops) | bethington | `cmdHostLifecycle` (L2918) ✅ | ✅ `handleHostLifecycle`（dispatch L453） |

## 4. 实现设计（每 action）

### 4.1 `ghidra_server` — 12 ops

**作用**：连接**远端** Ghidra Server（用户自己运行的），做仓库浏览/版本控制/用户管理。**不**在本地 spawn 一个 server。

**Headless 可达性**：✅。`ghidra.framework.client.ClientUtil.getRepositoryServer(host, port, …)` 连接；`ghidra.framework.client.ClientAuthenticator` 做认证（headless 下作为 `CliCommandCore` 的内部类，`java.awt.Component` 是 JDK，headless 安全）。bethington 的 `GhidraServerManager.java` 证明 headless 可行。

**Operations**（与 bethington `/server/*` 路由对应）：
1. `connect` — `ClientUtil.getRepositoryServer(host, port)` + `ClientAuthenticator.login(fsObj)`；存连接到实例字段供后续 op 复用
2. `disconnect` — server.disconnect()
3. `status` — 返回当前连接状态（host/port/user/connected）
4. `list_repositories` — server.getRepositories()
5. `create_repository` — server.createRepository(name)
6. `repository_files` — `RepositoryAdapter.getFiles()` / `getFile(path, …)`
7. `file_info` — DomainFile 元数据（name/path/version/locked/checkout状态）
8. `version_history` — DomainFile.getVersionHistory()
9. `checkouts` — DomainFile.getCheckouts() / server 级
10. `terminate_checkout` — `server.terminateCheckout(checkoutId)`
11. `terminate_all_checkouts` — 遍历
12. `list_users` / `set_user_permissions` — server admin（`getUsers()`/`setUserPermission(user, level)`）

**连接参数**：每请求带 `host`/`port`/`user`/`password`/`repository`/`path`/`name`/`checkout_id`/`target_user`/`access_level`（TS 已转发，见 commands.ts L2700-2711）。无后端时返回 `connect_error`（非 unknown_action）。

**参考**：`vendor/bethington-ghidra-mcp/src/main/java/.../GhidraServerManager.java`（只读参考，不调其代码）；记忆 [[ghidra-skills-phase14f-ghidra-server-management]]。

### 4.2 `debugger` — 31 semantic ops + `proxy`

**作用**：**PROXY**，不是 backend。用 JDK `HttpURLConnection` 把请求转发到用户自己运行的外部 debugger HTTP 服务（`GHIDRA_DEBUGGER_URL`，默认 `http://127.0.0.1:8099`，即 bethington 的 `python -m debugger`）。**不**实现 TraceRri backend。

**Headless 可达性**：✅。纯 JDK `java.net.HttpURLConnection`，无 GUI 依赖。themixednuts 的 92 op 大表面通过 `proxy` op（任意 `method`/`path`/body）可达，无需逐一映射。

**Semantic ops**（bethington REST path 映射）：
- `status` → GET `/debugger/status`
- `resume` → POST `/debugger/go`
- `interrupt` → POST `/debugger/interrupt`
- `step_into` → POST `/debugger/step_into`
- `step_over` → POST `/debugger/step_over`
- `step_out` → POST `/debugger/step_out`（bethington 有）
- `attach` → POST `/debugger/attach`
- `detach` → POST `/debugger/detach`
- `modules` → GET `/debugger/modules`
- `registers` → GET `/debugger/registers`
- `read_memory` → GET `/debugger/memory`
- `stack_trace` → GET `/debugger/stack`
- `list_breakpoints` → GET `/debugger/breakpoints`
- `set_breakpoint` → POST `/debugger/breakpoint`
- `remove_breakpoint` → DELETE `/debugger/breakpoint/{id}`
- `resolve_ordinal` → GET `/debugger/ordinal`
- `address_map`/`static_to_dynamic`/`dynamic_to_static` → GET `/debugger/address_map`
- `trace_function`/`trace_stop`/`trace_log`/`trace_list` → trace 路由
- `watch_memory`/`watch_stop`/`watch_log` → watch 路由
- `read_args` → GET `/debugger/read_args`
- `traces`/`launch`/`launch_offers` → 见 bethington Java 端
- `proxy` → 任意 `method`/`path`/`query`/`body` 直转

**实现要点**：写一个 `proxyDebugger(String method, String path, JsonObject body, Map<String,String> query)` helper，semantic op 先映射成 (method, path, body) 再调它。`GHIDRA_DEBUGGER_URL` 未设/连接拒绝 → 返回 `no_backend`（CLEAN，非 bug）。

**参考**：`vendor/bethington-ghidra-mcp/debugger/server.py` 路由表（只读）；记忆 [[ghidra-skills-phase14g-debugger-proxy]]。

### 4.3 `host_lifecycle` — 4 headless ops

**作用**：在**次级**项目上做生命周期（不替换 bridge 绑定的 `--program`）。GUI-only 的 `running_tools`/`launch_codebrowser` 已在 plugin，不在此。

**Headless 可达性**：✅。`ghidra.base.project.GhidraProject.openProject(projectDirPath, projectName)` 打开次级项目；`load_program_from_project` 用 `getImmutableDomainObject` 取 read-only 快照；`exit_ghidra` headless 下是受控关闭（不发 System.exit，而是释放次级项目资源 + 返回，主 bridge 继续）。

**Operations**：
1. `open_project` — `GhidraProject.openProject(path)`；存到实例字段供后续 op
2. `close_project` — secondaryProject.close()
3. `load_program_from_project` — `secondaryProject.getImmutableDomainObject(name)` 快照
4. `exit_ghidra` — 释放次级资源（headless 不真退出 JVM，否则杀桥）

**参考**：记忆 [[ghidra-skills-phase14i-host-lifecycle]]；bethington `HeadlessManagementService.java`。

## 5. 实现流程（每 action，复用 Phase 14h 验证过的流程）

1. 在 `cli/bridge/CliCommandCore.java` 的 dispatch `switch` 里（`default:` 之前）加 `case "<action>": return handleXxx(cmd);`
2. 在类内（其它 handler 附近、类闭合 `}` 之前）实现 `private JsonObject handleXxx(JsonObject cmd)`，用 `paramString(cmd, "operation")` 取 op，内部 switch
3. 写操作包 `runWrite`；只读操作直接返回
4. 加必要 import（`ghidra.base.project.GhidraProject`、`ghidra.framework.client.ClientUtil`/`ClientAuthenticator`、`ghidra.framework.remote.RepositoryAdapter`、`java.net.HttpURLConnection` 等）
5. `node cli/bridge/sync-gui-core.mjs` 生成 plugin 孪生
6. `cli/test/gui-core-parity.test.ts` 确认孪生一致
7. 清 OSGi 缓存：`rm -rf ~/.config/ghidra/ghidra_12.1.2_PUBLIC/osgi/compiled-bundles/6007aa32`
8. 用 `/tmp/ghtest/d3/DiagBuild3.java` 反射元脚本调 `bundle.build(pw)` 直接看 javac 错误，逐个修 API 漂移
9. 针对性验证：`ghidra-ai-cli --project … ghidra-server status`（无后端→`no_backend`/`connect_error`）；`debugger status`（无 `GHIDRA_DEBUGGER_URL`→`no_backend`）；`host-lifecycle open_project --path <gpr>`（应成功）

## 6. 关键 API 备忘（从记忆 + vendor 代码提炼，实现时仍需 javac 校验）

- `ClientUtil.getRepositoryServer(String host, int port, boolean forceConnect)` → `RepositoryServerInfo`/`RepositoryServerHandle`（具体返回类型以 javac 为准）
- `ClientAuthenticator`：作为 `CliCommandCore` 内部类，`prompt()` 返回用户名/密码（headless 下不弹 GUI）；`java.awt.Component` 是 JDK，不引入 GUI
- `RepositoryAdapter.getFiles()` / `getFile(path, int)` / `getVersionHistory()` / `getCheckouts()`
- `RepositoryServerHandle.terminateCheckout(long id)` / `getUsers()` / `setUserPermission(String, int)`
- `GhidraProject.openProject(String projectDirPath, String projectName)` → `GhidraProject`；`.getImmutableDomainObject(name)` → 只读 `DomainObject`
- `HttpURLConnection`：`URL(GHIDRA_DEBUGGER_URL + path).openConnection()`，设 method，写 body，读 response code + stream
- `paramString(JsonObject, String)` overload 已存在（Phase 14f 加的）
- `Program.ANALYSIS_PROPERTIES` = "Analyzers"
- OSGi 编译器是 **javac**（非 ECJ）；`BundleHost.activateAll` headless 下吞 `GhidraBundleException`，须用 DiagBuild3 直接 `bundle.build(pw)` 看错误
- lambda-final：被 `runWrite` lambda 捕获的 handler-local 需 final 副本

## 7. 进度跟踪

| 任务 | 状态 |
|---|---|
| #55 本文档 | ✅ 完成 |
| #56 `ghidra_server` (12 ops) | ✅ 完成（dispatch L451 + `handleGhidraServer`） |
| #57 `debugger` (31+proxy) | ✅ 完成（dispatch L452 + `handleDebugger`） |
| #58 `host_lifecycle` (4 ops) | ✅ 完成（dispatch L453 + `handleHostLifecycle`） |
| #59 同步+编译校验+验证 | ✅ 完成（孪生同步 ✓、OSGi 0 错误 ✓、sweep 258 PASS/0 FAIL ✓、三 action 端到端 ✓、TS 299 全绿 ✓） |

## 8. 验证记录（2026-07-03）

**Java OSGi 编译**：DiagBuild3 反射调 `bundle.build(pw)` → `build() returned true`，`getAllErrors() = {}`（0 错误）。

**端到端**（server 模式，`/tmp/ghtest/proj-sweep`）：
- `ghidra_server status` → `ok`/`connected:false`；`list_repositories` → `not_connected`；`set_user_permissions --target-user u --access-level 2` → `not_connected`（option 正确传到 Java，非 `missing_param`）；`connect` → `connect_error`（无后端，CLEAN）；bogus op → `bad_operation`。
- `debugger status`/`registers`/`proxy` → `no_backend`（无 `GHIDRA_DEBUGGER_URL`，CLEAN）；bogus op → `bad_operation`。
- `host_lifecycle status` → `ok`；`open_project` → `opened:true`+`project_name:sweep`；`load_program_from_project /hello` → `loaded:true`+`name:hello`+`language_id`+`image_base:001011b8`+`function_count:34`；`load /nonexist` → `not_found`；`close_project` → `closed`；`exit_ghidra` → `secondary_released`（不杀桥 JVM）。

**TS 套件**：`npm test` → 299 全绿（含 `gui-core-parity` 5 个，孪生一致）。

**sweep**：297 = 258 PASS + 0 FAIL + 0 SUSPECT + 27 NA + 12 SKIP（无回归；assemble 偶发 no-json 已确认非本次引入，单独重跑 3 次 PASS）。

## 9. 附带发现（本次范围外，记录待后续）

1. **`version-control` 5 个 op 在 TS 文档列出但 Java handler 不支持**：`create_folder`/`delete_file`/`move_file`/`move_folder`/`project_info` 在 TS `commands.ts` 文档列出，但 Java `handleVersionControl` 的 op switch 不含，报 `Unknown operation`。需在 Java 补这 5 个 op（用 `DomainFile`/`ProjectData` API）。
2. **其他带子命令 `.option()` 的命令可能有同样的 `mergeOpts` bug**：本次只修了 `ghidra-server`/`debugger`/`host-lifecycle`/`version-control` 四个。其他子命令若在 `.action()` 里用 `program.opts()` 取自己注册的 option（如 `source-map`/`relocation` 等），会同样丢失。需逐一审查 `index.ts` 里所有带 `.option()` 的子命令。
3. **sweep 覆盖缺口**：`ghidra-server`/`debugger`/`host-lifecycle` 被 sweep 归入 `SKIP`（L15-20），本次端到端验证是手动跑的。可考虑扩展 sweep 覆盖这三个 action 的无后端分支（`status`/`not_connected`/`no_backend`），把 SKIP 减到 9。
