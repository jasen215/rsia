# rsia error codes

Generated from `ErrorCode` (`crates/rsia-protocol/src/catalog.rs`). Do not edit by hand.
Regenerate with: `cargo test -p rsia-protocol write_manual -- --ignored`

### -32700 `parse_error`

- class: protocol, retryable: no
- 含义: parse error
- 触发条件: the request body is not valid JSON
- 处理建议: fix the request body; no retry

### -32600 `invalid_request`

- class: protocol, retryable: no
- 含义: invalid request
- 触发条件: the envelope violates JSON-RPC or a protocol rule
- 处理建议: fix the envelope shape; no retry

### -32001 `version_mismatch`

- class: protocol, retryable: no
- 含义: protocol version mismatch
- 触发条件: the request's major protocol version is not accepted
- 处理建议: restart or upgrade the daemon so both sides speak the same major version; no retry

### -32002 `protocol_version_missing`

- class: protocol, retryable: no
- 含义: protocol_version is required
- 触发条件: `params.protocol_version` is absent
- 处理建议: send `protocol_version` in the request params; no retry

### 1001 `unauthorized`

- class: auth, retryable: no
- 含义: unauthorized
- 触发条件: the caller lacks the identity this method requires
- 处理建议: authenticate correctly; no retry

### 1002 `forbidden`

- class: auth, retryable: no
- 含义: forbidden
- 触发条件: the caller is authenticated but not allowed to call this method
- 处理建议: use an identity with the required permission; no retry

### 1003 `not_found`

- class: not_found, retryable: no
- 含义: not found
- 触发条件: the referenced session, workspace, or resource does not exist
- 处理建议: check the identifier and list what exists before retrying; no retry

### 1004 `conflict`

- class: conflict, retryable: yes
- 含义: conflict
- 触发条件: two writers raced on the same mutable resource
- 处理建议: re-read the current state and retry with it

### 1005 `validation`

- class: validation, retryable: no
- 含义: validation failed
- 触发条件: a request field failed validation
- 处理建议: fix the field named in `data.details`; no retry

### 1006 `budget_exceeded`

- class: budget_exceeded, retryable: no
- 含义: budget exceeded
- 触发条件: the turn or session exceeded its token or cost budget
- 处理建议: raise the budget in config or start a new session; no retry

### 1007 `estop_active`

- class: security, retryable: no
- 含义: emergency stop is active
- 触发条件: the emergency stop is engaged
- 处理建议: clear the emergency stop before retrying; no retry

### 1008 `approval_required`

- class: security, retryable: no
- 含义: approval required
- 触发条件: the tool call needs an approval that has not been granted
- 处理建议: approve the request in the approval prompt or pre-allow the action in `rsia permissions`; no retry

### 1009 `approval_denied`

- class: security, retryable: no
- 含义: approval denied
- 触发条件: the user denied the approval request
- 处理建议: adjust the permission rules or ask again with a different action; no retry

### 1010 `sandbox_unavailable`

- class: sandbox, retryable: no
- 含义: sandbox unavailable
- 触发条件: the sandbox backend cannot run on this machine
- 处理建议: install the platform sandbox backend (`bubblewrap` on Linux) and re-run `rsia doctor`; no retry

### 1011 `sandbox_violation`

- class: sandbox, retryable: no
- 含义: sandbox violation
- 触发条件: the command tried to leave the sandbox boundary
- 处理建议: keep the command inside the sandboxed roots; no retry

### 1012 `command_blocked`

- class: security, retryable: no
- 含义: command blocked by policy
- 触发条件: the shell policy blocks this command
- 处理建议: run an allowed command or change the shell policy in config; no retry

### 1013 `file_not_read`

- class: validation, retryable: no
- 含义: file must be read before it is written
- 触发条件: the file was written or edited before being read
- 处理建议: read the file first, then edit it; no retry

### 1014 `stale_read`

- class: conflict, retryable: yes
- 含义: stale read
- 触发条件: the read the write was based on is no longer the latest state
- 处理建议: re-read the file and retry the edit on the current content

### 1015 `workspace_busy`

- class: conflict, retryable: yes
- 含义: workspace is busy
- 触发条件: another turn holds the workspace lock
- 处理建议: wait for the running turn to finish, then retry

### 1016 `path_escaped`

- class: security, retryable: no
- 含义: path escapes the workspace
- 触发条件: the path resolves outside the workspace roots
- 处理建议: keep paths inside the registered workspace or add the directory with `rsia workspace add`; no retry

### 1017 `tool_timeout`

- class: timeout, retryable: yes
- 含义: tool timed out
- 触发条件: the tool call exceeded its time budget
- 处理建议: retry with a longer tool timeout in config, or split the command

### 1018 `tool_failed`

- class: internal, retryable: no
- 含义: tool failed
- 触发条件: the tool itself returned an error
- 处理建议: read the tool's error detail and fix the command; no retry

### 1019 `receipt_invalid`

- class: security, retryable: no
- 含义: receipt invalid
- 触发条件: a tool receipt failed verification
- 处理建议: the log may be tampered or corrupt; re-run `rsia doctor` and check the storage volume; no retry

### 1020 `provider_timeout`

- class: timeout, retryable: yes
- 含义: provider timed out
- 触发条件: the provider did not answer in time
- 处理建议: retry; if it repeats, check the provider's status

### 1021 `provider_rate_limited`

- class: provider, retryable: yes
- 含义: provider rate limited
- 触发条件: the provider answered 429
- 处理建议: retry with backoff; check the provider's quota

### 1022 `provider_error`

- class: provider, retryable: yes
- 含义: provider error
- 触发条件: the provider answered with a server error
- 处理建议: retry with backoff; if it repeats, check the provider's status

### 1023 `storage_full`

- class: storage, retryable: yes
- 含义: storage full
- 触发条件: the data root's volume has no space left
- 处理建议: free space on the data root's volume (see `rsia doctor`), then retry

### 1024 `blob_corrupt`

- class: storage, retryable: yes
- 含义: blob is corrupt
- 触发条件: a blob failed its integrity check
- 处理建议: restore from backup or remove the corrupt blob; retry after repair

### 1025 `event_log_gap`

- class: storage, retryable: yes
- 含义: event log gap
- 触发条件: the event log is missing a sequence number
- 处理建议: run the daemon so it resyncs the log, then retry

### 1026 `torn_tail`

- class: storage, retryable: yes
- 含义: torn tail
- 触发条件: the log's tail was torn by a crash mid-write
- 处理建议: the daemon isolates the torn tail on restart; restart and retry

### 1027 `config_invalid`

- class: config, retryable: no
- 含义: invalid configuration
- 触发条件: the configuration does not satisfy the schema
- 处理建议: run `rsia config validate` for the offending field; no retry

### 1028 `config_apply_failed`

- class: config, retryable: no
- 含义: config apply failed
- 触发条件: the configuration failed to apply at runtime
- 处理建议: run `rsia config validate`, fix the field, then re-apply; no retry

### 1029 `restart_required`

- class: config, retryable: no
- 含义: restart required
- 触发条件: the applied change needs a daemon restart to take effect
- 处理建议: restart with `rsia daemon stop && rsia daemon start`; no retry

### 1030 `binding_immutable`

- class: config, retryable: no
- 含义: binding is immutable
- 触发条件: the session-to-workspace binding cannot change after creation
- 处理建议: create a new session with the wanted binding; no retry

### 1031 `version_conflict`

- class: conflict, retryable: yes
- 含义: version conflict
- 触发条件: the edit targets a version that no longer exists
- 处理建议: re-read the current version and retry the change on it

### 1032 `todo_rejected`

- class: validation, retryable: no
- 含义: todo rejected
- 触发条件: the todo update violates the projection rules
- 处理建议: fix the todo payload named in the error detail; no retry

### 1033 `internal_error`

- class: internal, retryable: no
- 含义: internal error
- 触发条件: an unexpected failure inside rsia
- 处理建议: check the daemon log at the path `rsia status` prints, and file a bug if it repeats; no retry

### 1034 `resync_required`

- class: protocol, retryable: no
- 含义: resync required
- 触发条件: the client's event cursor is behind the log's retention
- 处理建议: re-attach the session from the earliest available event; no retry

### -32601 `method_not_found`

- class: protocol, retryable: no
- 含义: method not found
- 触发条件: the method name is not in the catalog
- 处理建议: check the method spelling against the protocol method catalog; a CLI newer than the daemon also reports this - restart the daemon; no retry

### -32602 `invalid_params`

- class: protocol, retryable: no
- 含义: invalid params
- 触发条件: the method params violate the method's schema
- 处理建议: fix the params named in the error detail; no retry

### 1035 `not_implemented`

- class: protocol, retryable: no
- 含义: method not implemented
- 触发条件: the method is cataloged but this daemon does not implement it
- 处理建议: usually a CLI newer than the daemon: restart or upgrade the daemon; no retry

### 1036 `cursor_invalid`

- class: protocol, retryable: no
- 含义: cursor invalid
- 触发条件: the pagination cursor no longer matches the collection
- 处理建议: restart pagination from the first page; no retry

### 1037 `index_rebuilding`

- class: conflict, retryable: yes
- 含义: index rebuilding
- 触发条件: the SQLite index is being rebuilt and cannot answer yet
- 处理建议: wait for the rebuild to finish, then retry

### 1038 `context_budget_too_small`

- class: config, retryable: no
- 含义: context budget too small
- 触发条件: the configured context budget cannot fit the required slices
- 处理建议: raise the context budget in config; `rsia config validate` shows the schema; no retry

### 1039 `provider_auth`

- class: auth, retryable: no
- 含义: provider authentication failed
- 触发条件: the provider rejected the credential
- 处理建议: re-run `rsia provider login` for that provider; no retry

### 1040 `provider_unavailable`

- class: provider, retryable: yes
- 含义: provider unavailable
- 触发条件: the provider endpoint is unreachable
- 处理建议: retry; if it repeats, check the network and the provider's status

### 1041 `provider_capability`

- class: config, retryable: no
- 含义: provider capability unsupported
- 触发条件: the model does not support the requested capability
- 处理建议: drop the capability from the request or pick a model that supports it; no retry

### 1042 `too_many_requests`

- class: conflict, retryable: yes
- 含义: too many requests
- 触发条件: the daemon is serving more concurrent requests than allowed
- 处理建议: retry after the in-flight requests finish

### 1043 `cron_invalid_rule`

- class: validation, retryable: no
- 含义: cron rule is invalid
- 触发条件: the cron rule is not a valid schedule
- 处理建议: fix the rule with `rsia cron edit`; no retry

### 1044 `cron_timeout`

- class: timeout, retryable: yes
- 含义: cron run timed out
- 触发条件: a cron run exceeded its time budget
- 处理建议: retry the job, or raise its timeout in the cron rule

### 1045 `provider_output_incomplete`

- class: provider, retryable: yes
- 含义: provider output hit the limit and automatic continuation did not complete the answer
- 触发条件: provider output hit the limit and automatic continuation did not complete the answer
- 处理建议: retry, or reduce the ask so the answer fits one stream

### 1046 `provider_empty_completion`

- class: provider, retryable: yes
- 含义: provider returned no visible answer after automatic continuation
- 触发条件: the provider returned no visible answer after automatic continuation
- 处理建议: retry; if it repeats, shorten the prompt or switch the model

### 1047 `provider_stream_interrupted`

- class: provider, retryable: yes
- 含义: provider stream ended without a terminal frame
- 触发条件: the provider stream ended without a terminal frame
- 处理建议: retry; the turn resumes from the last delivered event

### 1048 `provider_stream_error`

- class: provider, retryable: yes
- 含义: provider reported an error mid-stream
- 触发条件: the provider reported an error mid-stream
- 处理建议: retry with backoff; if it repeats, check the provider's status

### 1049 `provider_decode_error`

- class: provider, retryable: yes
- 含义: provider stream could not be decoded
- 触发条件: the provider stream could not be decoded
- 处理建议: retry; if it repeats, check the provider's API version and model name

### 1050 `provider_output_cap`

- class: provider, retryable: yes
- 含义: provider output exceeded the stream ceiling
- 触发条件: provider output exceeded the stream ceiling
- 处理建议: split the ask or raise the output cap in config

### 1051 `provider_context_overflow`

- class: provider, retryable: yes
- 含义: provider context overflow
- 触发条件: the request exceeded the provider's context window
- 处理建议: compact the session or shorten the prompt, then retry

### 1052 `provider_quota_exceeded`

- class: provider, retryable: yes
- 含义: provider quota exceeded
- 触发条件: the provider account is out of quota
- 处理建议: check the provider's billing or quota page; retry after quota resets
