//! The executable method table: one row binds a wire name to two concrete
//! types (spec 24 §3.2, rule 10).

use serde_json::Value;

use crate::ui_page::UiPageWire;
use crate::{DomainError, Goal, SkillsList};

use super::channel_views::{
    ChannelBindingView, ChannelMemberListView, ChannelPairPendingView, ChannelStatusView,
    MemberView,
};
use super::common::{Ack, Capability, MethodKind, Page};
use super::credential::{
    CredentialDeleteParams, CredentialDeleteView, CredentialPutParams, CredentialPutView,
    CredentialStatusView,
};
use super::cron_views::{CronRunView, CronStatusView, CronSummary, CronUpdateResult, CronView};
use super::params::{
    AgentCreateParams, AgentGetParams, AgentListParams, ApprovalRespondParams, AuditFilter,
    BlobGetParams, BlobPutParams, ChannelBindingSetMemoryParams, ChannelBindingSetToolsParams,
    ChannelBindingsParams, ChannelMemberAddParams, ChannelMemberListParams,
    ChannelMemberRemoveParams, ChannelMemberSetRoleParams, ChannelPairApproveParams,
    ChannelPairDenyParams, ChannelPairPendingParams, ChannelUnbindParams, ClientCapabilitiesParams,
    ConfigApplyParams, ConfigGetParams, ConfigModelsParams, CronCreateParams, CronDeleteParams,
    CronGetParams, CronListParams, CronRunParams, CronRunsParams, CronUpdateParams,
    DaemonCapabilitiesParams, LogRecordParams, McpLoginParams, NoParams, PresetGetParams,
    PresetListParams, PresetResolveParams, ProviderTestParams, SecurityEstopParams,
    SecurityResumeParams, SecurityStatusParams, SessionAttachParams, SessionCreateParams,
    SessionDetachParams, SessionEffortParams, SessionIdParams, SessionListParams,
    SessionModelParams, SessionRewindParams, SessionUiPageParams, StreamCloseParams,
    TurnCancelParams, TurnInput, WorkspaceAddParams, WorkspaceListParams, WorkspaceRemoveParams,
    WorkspaceRenameParams, WorkspaceReorderParams, WorkspaceTrustGetParams,
    WorkspaceTrustSetParams, canonical_params, canonical_result,
};
use super::permissions::{
    BaselineConfirmResult, PermissionRuleView, RulesAddParams, RulesListParams, RulesListResult,
    RulesRevokeParams, RulesRevokeResult, RulesSuggestParams, RulesSuggestResult,
};
use super::shell::{
    ShellUserCancelParams, ShellUserCancelView, ShellUserExecParams, ShellUserExecView,
};
use super::views::{
    AgentCreateView, AgentSummary, AgentView, AttachmentHandle, AuditRecord, BlobGetView,
    BlobPutView, ConfigApplyView, ConfigGetView, ConfigStatusView, DaemonCapabilitiesView,
    DaemonHealthView, McpLoginView, ModelCatalogView, PresetSummary, PresetView, ProviderTestView,
    ResolvedPresetView, SecurityStatusView, SessionEffortView, SessionHandle, SessionModelView,
    SessionSummary, TurnReceipt, WorkspaceListValue, WorkspaceRemovedView, WorkspaceSummary,
    WorkspaceTrustSetView, WorkspaceTrustView,
};

/// One method: its frozen name, its kind, and the two types it binds.
#[derive(Debug, Clone, Copy)]
pub struct Method {
    pub name: &'static str,
    pub kind: MethodKind,
    pub params_type: &'static str,
    pub result_type: &'static str,
    pub params_canonical: fn(&Value) -> Result<Value, DomainError>,
    pub result_canonical: fn(&Value) -> Result<Value, DomainError>,
}

macro_rules! method {
    ($name:literal, $kind:ident, $params:ty, $params_name:literal, $result:ty, $result_name:literal) => {
        Method {
            name: $name,
            kind: MethodKind::$kind,
            params_type: $params_name,
            result_type: $result_name,
            params_canonical: canonical_params::<$params>,
            result_canonical: canonical_result::<$result>,
        }
    };
}

impl Method {
    /// Every method, in spec table order.
    pub const ALL: &'static [Method] = &[
        method!(
            "daemon.health",
            Query,
            NoParams,
            "NoParams",
            DaemonHealthView,
            "DaemonHealthView"
        ),
        method!(
            "daemon.capabilities",
            Query,
            DaemonCapabilitiesParams,
            "DaemonCapabilitiesParams",
            DaemonCapabilitiesView,
            "DaemonCapabilitiesView"
        ),
        method!(
            "client.capabilities",
            Command,
            ClientCapabilitiesParams,
            "ClientCapabilitiesParams",
            Ack,
            "Ack"
        ),
        method!(
            "agent.list",
            Query,
            AgentListParams,
            "AgentListParams",
            Page<AgentSummary>,
            "Page<AgentSummary>"
        ),
        method!(
            "agent.get",
            Query,
            AgentGetParams,
            "AgentGetParams",
            AgentView,
            "AgentView"
        ),
        method!(
            "agent.create",
            Command,
            AgentCreateParams,
            "AgentCreateParams",
            AgentCreateView,
            "AgentCreateView"
        ),
        method!(
            "workspace.list",
            Query,
            WorkspaceListParams,
            "WorkspaceListParams",
            WorkspaceListValue,
            "WorkspaceListValue"
        ),
        method!(
            "workspace.trust_get",
            Query,
            WorkspaceTrustGetParams,
            "WorkspaceTrustGetParams",
            WorkspaceTrustView,
            "WorkspaceTrustView"
        ),
        method!(
            "workspace.trust_set",
            Command,
            WorkspaceTrustSetParams,
            "WorkspaceTrustSetParams",
            WorkspaceTrustSetView,
            "WorkspaceTrustSetView"
        ),
        method!(
            "workspace.rename",
            Command,
            WorkspaceRenameParams,
            "WorkspaceRenameParams",
            WorkspaceSummary,
            "WorkspaceSummary"
        ),
        method!(
            "workspace.add",
            Command,
            WorkspaceAddParams,
            "WorkspaceAddParams",
            WorkspaceSummary,
            "WorkspaceSummary"
        ),
        method!(
            "workspace.remove",
            Command,
            WorkspaceRemoveParams,
            "WorkspaceRemoveParams",
            WorkspaceRemovedView,
            "WorkspaceRemovedView"
        ),
        method!(
            "workspace.reorder",
            Command,
            WorkspaceReorderParams,
            "WorkspaceReorderParams",
            WorkspaceListValue,
            "WorkspaceListValue"
        ),
        method!(
            "preset.list",
            Query,
            PresetListParams,
            "PresetListParams",
            Page<PresetSummary>,
            "Page<PresetSummary>"
        ),
        method!(
            "preset.get",
            Query,
            PresetGetParams,
            "PresetGetParams",
            PresetView,
            "PresetView"
        ),
        method!(
            "preset.resolve",
            Query,
            PresetResolveParams,
            "PresetResolveParams",
            ResolvedPresetView,
            "ResolvedPresetView"
        ),
        method!(
            "session.create",
            Command,
            SessionCreateParams,
            "SessionCreateParams",
            SessionHandle,
            "SessionHandle"
        ),
        method!(
            "session.attach",
            Command,
            SessionAttachParams,
            "SessionAttachParams",
            AttachmentHandle,
            "AttachmentHandle"
        ),
        method!(
            "session.detach",
            Command,
            SessionDetachParams,
            "SessionDetachParams",
            Ack,
            "Ack"
        ),
        method!(
            "session.list",
            Query,
            SessionListParams,
            "SessionListParams",
            Page<SessionSummary>,
            "Page<SessionSummary>"
        ),
        method!(
            "session.ui_page",
            Query,
            SessionUiPageParams,
            "SessionUiPageParams",
            UiPageWire,
            "UiPageWire"
        ),
        method!(
            "session.cancel",
            Command,
            SessionIdParams,
            "SessionIdParams",
            Ack,
            "Ack"
        ),
        method!(
            "session.rewind",
            Command,
            SessionRewindParams,
            "SessionRewindParams",
            Ack,
            "Ack"
        ),
        method!(
            "session.delete",
            Command,
            SessionIdParams,
            "SessionIdParams",
            SessionSummary,
            "SessionSummary"
        ),
        method!(
            "session.restore",
            Command,
            SessionIdParams,
            "SessionIdParams",
            SessionSummary,
            "SessionSummary"
        ),
        method!(
            "blob.put",
            Command,
            BlobPutParams,
            "BlobPutParams",
            BlobPutView,
            "BlobPutView"
        ),
        method!(
            "blob.get",
            Query,
            BlobGetParams,
            "BlobGetParams",
            BlobGetView,
            "BlobGetView"
        ),
        method!(
            "stream.close",
            Command,
            StreamCloseParams,
            "StreamCloseParams",
            Ack,
            "Ack"
        ),
        method!(
            "turn.start",
            Command,
            TurnInput,
            "TurnInput",
            TurnReceipt,
            "TurnReceipt"
        ),
        method!(
            "turn.cancel",
            Command,
            TurnCancelParams,
            "TurnCancelParams",
            Ack,
            "Ack"
        ),
        method!(
            "config.get",
            Query,
            ConfigGetParams,
            "ConfigGetParams",
            ConfigGetView,
            "ConfigGetView"
        ),
        method!(
            "config.status",
            Query,
            NoParams,
            "NoParams",
            ConfigStatusView,
            "ConfigStatusView"
        ),
        method!(
            "config.models",
            Query,
            ConfigModelsParams,
            "ConfigModelsParams",
            ModelCatalogView,
            "ModelCatalogView"
        ),
        method!(
            "config.apply",
            Command,
            ConfigApplyParams,
            "ConfigApplyParams",
            ConfigApplyView,
            "ConfigApplyView"
        ),
        method!(
            "provider.test",
            Command,
            ProviderTestParams,
            "ProviderTestParams",
            ProviderTestView,
            "ProviderTestView"
        ),
        method!(
            "credential.put",
            Command,
            CredentialPutParams,
            "CredentialPutParams",
            CredentialPutView,
            "CredentialPutView"
        ),
        method!(
            "credential.delete",
            Command,
            CredentialDeleteParams,
            "CredentialDeleteParams",
            CredentialDeleteView,
            "CredentialDeleteView"
        ),
        method!(
            "credential.status",
            Query,
            NoParams,
            "NoParams",
            CredentialStatusView,
            "CredentialStatusView"
        ),
        method!(
            "security.status",
            Query,
            SecurityStatusParams,
            "SecurityStatusParams",
            SecurityStatusView,
            "SecurityStatusView"
        ),
        method!(
            "security.estop",
            Command,
            SecurityEstopParams,
            "SecurityEstopParams",
            Ack,
            "Ack"
        ),
        method!(
            "security.resume",
            Command,
            SecurityResumeParams,
            "SecurityResumeParams",
            Ack,
            "Ack"
        ),
        method!(
            "approval.respond",
            Command,
            ApprovalRespondParams,
            "ApprovalRespondParams",
            Ack,
            "Ack"
        ),
        method!(
            "approval.rules.list",
            Query,
            RulesListParams,
            "RulesListParams",
            RulesListResult,
            "RulesListResult"
        ),
        method!(
            "approval.rules.add",
            Command,
            RulesAddParams,
            "RulesAddParams",
            PermissionRuleView,
            "PermissionRuleView"
        ),
        method!(
            "approval.rules.revoke",
            Command,
            RulesRevokeParams,
            "RulesRevokeParams",
            RulesRevokeResult,
            "RulesRevokeResult"
        ),
        method!(
            "approval.rules.suggest",
            Query,
            RulesSuggestParams,
            "RulesSuggestParams",
            RulesSuggestResult,
            "RulesSuggestResult"
        ),
        method!(
            "approval.baseline.confirm",
            Command,
            NoParams,
            "NoParams",
            BaselineConfirmResult,
            "BaselineConfirmResult"
        ),
        method!(
            "audit.query",
            Query,
            AuditFilter,
            "AuditFilter",
            Page<AuditRecord>,
            "Page<AuditRecord>"
        ),
        method!(
            "skills.list",
            Query,
            NoParams,
            "NoParams",
            SkillsList,
            "SkillsList"
        ),
        method!(
            "channel.status",
            Query,
            NoParams,
            "NoParams",
            ChannelStatusView,
            "ChannelStatusView"
        ),
        method!(
            "channel.bindings",
            Query,
            ChannelBindingsParams,
            "ChannelBindingsParams",
            Page<ChannelBindingView>,
            "Page<ChannelBindingView>"
        ),
        method!(
            "channel.bindings.set_memory",
            Command,
            ChannelBindingSetMemoryParams,
            "ChannelBindingSetMemoryParams",
            ChannelBindingView,
            "ChannelBindingView"
        ),
        method!(
            "channel.bindings.set_tools",
            Command,
            ChannelBindingSetToolsParams,
            "ChannelBindingSetToolsParams",
            ChannelBindingView,
            "ChannelBindingView"
        ),
        method!(
            "channel.pair.pending",
            Query,
            ChannelPairPendingParams,
            "ChannelPairPendingParams",
            ChannelPairPendingView,
            "ChannelPairPendingView"
        ),
        method!(
            "channel.pair.approve",
            Command,
            ChannelPairApproveParams,
            "ChannelPairApproveParams",
            ChannelBindingView,
            "ChannelBindingView"
        ),
        method!(
            "channel.pair.deny",
            Command,
            ChannelPairDenyParams,
            "ChannelPairDenyParams",
            Ack,
            "Ack"
        ),
        method!(
            "channel.unbind",
            Command,
            ChannelUnbindParams,
            "ChannelUnbindParams",
            Ack,
            "Ack"
        ),
        method!(
            "channel.member.list",
            Query,
            ChannelMemberListParams,
            "ChannelMemberListParams",
            ChannelMemberListView,
            "ChannelMemberListView"
        ),
        method!(
            "channel.member.add",
            Command,
            ChannelMemberAddParams,
            "ChannelMemberAddParams",
            MemberView,
            "MemberView"
        ),
        method!(
            "channel.member.remove",
            Command,
            ChannelMemberRemoveParams,
            "ChannelMemberRemoveParams",
            Ack,
            "Ack"
        ),
        method!(
            "channel.member.set_role",
            Command,
            ChannelMemberSetRoleParams,
            "ChannelMemberSetRoleParams",
            MemberView,
            "MemberView"
        ),
        method!(
            "cron.list",
            Query,
            CronListParams,
            "CronListParams",
            Page<CronSummary>,
            "Page<CronSummary>"
        ),
        method!(
            "cron.get",
            Query,
            CronGetParams,
            "CronGetParams",
            CronView,
            "CronView"
        ),
        method!(
            "cron.create",
            Command,
            CronCreateParams,
            "CronCreateParams",
            CronView,
            "CronView"
        ),
        method!(
            "cron.update",
            Command,
            CronUpdateParams,
            "CronUpdateParams",
            CronUpdateResult,
            "CronUpdateResult"
        ),
        method!(
            "cron.delete",
            Command,
            CronDeleteParams,
            "CronDeleteParams",
            Ack,
            "Ack"
        ),
        method!(
            "cron.run",
            Command,
            CronRunParams,
            "CronRunParams",
            CronRunView,
            "CronRunView"
        ),
        method!(
            "cron.runs",
            Query,
            CronRunsParams,
            "CronRunsParams",
            Page<CronRunView>,
            "Page<CronRunView>"
        ),
        method!(
            "cron.status",
            Query,
            NoParams,
            "NoParams",
            CronStatusView,
            "CronStatusView"
        ),
        method!(
            "session.model",
            Command,
            SessionModelParams,
            "SessionModelParams",
            SessionModelView,
            "SessionModelView"
        ),
        method!(
            "session.effort",
            Command,
            SessionEffortParams,
            "SessionEffortParams",
            SessionEffortView,
            "SessionEffortView"
        ),
        method!(
            "session.goal.get",
            Query,
            SessionIdParams,
            "SessionIdParams",
            Option<Goal>,
            "Option<Goal>"
        ),
        method!(
            "session.goal.clear",
            Command,
            SessionIdParams,
            "SessionIdParams",
            Ack,
            "Ack"
        ),
        method!(
            "mcp.login",
            Command,
            McpLoginParams,
            "McpLoginParams",
            McpLoginView,
            "McpLoginView"
        ),
        method!(
            "shell.user_exec",
            Command,
            ShellUserExecParams,
            "ShellUserExecParams",
            ShellUserExecView,
            "ShellUserExecView"
        ),
        method!(
            "shell.user_cancel",
            Command,
            ShellUserCancelParams,
            "ShellUserCancelParams",
            ShellUserCancelView,
            "ShellUserCancelView"
        ),
        method!(
            "log.record",
            Command,
            LogRecordParams,
            "LogRecordParams",
            Ack,
            "Ack"
        ),
    ];

    /// The row for a wire name, or `None` when the name is unknown.
    pub fn find(name: &str) -> Option<&'static Method> {
        Method::ALL.iter().find(|method| method.name == name)
    }

    /// Every wire name, in table order.
    pub fn names() -> Vec<&'static str> {
        Method::ALL.iter().map(|method| method.name).collect()
    }
}

/// The `daemon.capabilities` result, computed from the same tables clients use.
pub fn daemon_capabilities(protocol_version: &str) -> DaemonCapabilitiesView {
    DaemonCapabilitiesView {
        protocol_version: protocol_version.to_string(),
        methods: Method::names().into_iter().map(str::to_string).collect(),
        notifications: super::notifications::NotificationSpec::names()
            .into_iter()
            .map(str::to_string)
            .collect(),
        capabilities: Capability::ALL.to_vec(),
    }
}
