//! 把界面的调用分发到核心。

use serde::Serialize;
use skynet_ipc::{Call, ServerMessage};

use crate::core::{ApiError, Core};

fn reply<T: Serialize>(id: u64, result: Result<T, ApiError>) -> ServerMessage {
    match result {
        Ok(value) => ServerMessage::ok(id, &value),
        Err(error) => ServerMessage::err(id, error.code, error.message),
    }
}

fn store<T>(result: anyhow::Result<T>) -> Result<T, ApiError> {
    result.map_err(ApiError::internal)
}

/// 执行一个调用。可能阻塞（查询数据库、启动代理），要在阻塞线程上运行。
///
/// `Subscribe` 不在这里处理：它改变的是连接本身的状态，由管道那一层负责。
pub fn dispatch(core: &Core, id: u64, call: Call) -> ServerMessage {
    match call {
        Call::GetStatus => reply(id, Ok(core.status())),
        Call::GetSettings => reply(id, Ok(core.settings())),
        Call::SetSettings(settings) => reply(id, core.set_settings(settings)),
        Call::Subscribe => reply(id, Ok(())),

        Call::ListActiveFlows => reply(id, Ok(core.active_flows())),
        Call::ListPrompts => reply(id, Ok(core.prompts())),
        Call::ResolvePrompt(answer) => reply(id, core.resolve_prompt(answer)),

        Call::ListRules => reply(id, Ok(core.rules())),
        Call::SaveRule(rule) => reply(id, core.save_rule(rule)),
        Call::DeleteRule { id: rule_id } => reply(id, core.delete_rule(rule_id)),

        Call::QueryFlows(query) => reply(id, store(core.store().query_flows(&query))),
        Call::QueryStats(query) => reply(id, store(core.store().query_stats(&query))),
        Call::QueryTimeline(query) => reply(id, store(core.store().query_timeline(&query))),
        Call::QueryHttp(query) => reply(id, store(core.store().query_http(&query))),
        Call::GetHttp { id: http_id } => reply(
            id,
            store(core.store().get_http(http_id))
                .and_then(|detail| detail.ok_or_else(|| ApiError::not_found("没有这条记录（可能已被清理）"))),
        ),

        Call::GetTlsStatus => reply(id, Ok(core.tls_status())),
        Call::InstallCa => reply(id, core.install_ca()),
        Call::UninstallCa => reply(id, core.uninstall_ca()),
        Call::ExportCa => reply(id, core.export_ca()),
        Call::ClearAutoBypass { host } => reply(id, Ok(core.clear_auto_bypass(host.as_deref()))),

        Call::RunRetention => reply(id, store(core.run_retention())),
    }
}
