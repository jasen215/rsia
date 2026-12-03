---
title: Providers and models
description: Configure an OpenAI-compatible provider, store credentials safely, pick a default model, and verify the connection with rsia.
---

# Providers and models

rsia talks to models through OpenAI-compatible HTTP endpoints. A provider is a named
connection: a base URL, an optional credential, and a list of models with the limits used for
budgeting. One provider and one model form the deployment default that new turns use.

## OpenAI-compatible providers

An rsia provider speaks the OpenAI chat-completions shape, including streaming responses over
server-sent events. The base URL is the API root, with any version prefix and without a
trailing slash. Compatibility knobs cover the differences real endpoints have, such as which
field carries the output limit or how reasoning text is returned.

You can point rsia at a hosted service, a gateway, or a local server that implements the same
API. The provider definition does not depend on the vendor name; it depends on the wire
behavior.

## Where the configuration lives

Providers and the default pair live in `config.toml` in the rsia data root:

```toml
[model]
default_provider = "openrouter"
default_model = "deepseek/deepseek-chat"

[[providers]]
provider_id = "openrouter"
kind = "openai_compatible"
base_url = "https://openrouter.ai/api/v1"
secret_ref = "keychain:openrouter"
timeouts = { total_ms = 600000 }

[[providers.models]]
model = "deepseek/deepseek-chat"
label = "DeepSeek Chat"
context_window = 131072
max_output_tokens = 8192
capabilities = ["tools"]
```

Each provider has a stable id of up to 64 lowercase letters, digits, underscores, and hyphens,
starting with a lowercase letter or digit. Each model row declares its context window and output
cap; those values are the client's budget inputs, not guesses made at request time. Provider and
model changes are read at turn boundaries, so an edit affects the next turn and never the turn
already running.

## Credentials

A provider's `secret_ref` names where its credential comes from. The recommended target is the
operating system keychain, written as `keychain:<provider-id>`. On machines without a usable
keychain, rsia can write to its encrypted credential store instead, referenced as
`store:providers/<provider-id>`. Those are the only two reference forms; the value itself is
never placed in `config.toml`.

Secrets never belong in `config.toml`, in logs, in events, or in error messages. The
configuration holds only the reference. Commands that accept a key print nothing back, and
you can omit an inline value to be prompted with a masked line.

## Managing providers

List what is configured, or browse the built-in template catalog:

```bash
rsia provider list
rsia provider list --template
```

Create a provider from a template. `--model` is required; `custom` takes a hand-written base
URL:

```bash
rsia provider add <template-id> --model <model>
rsia provider add <template-id> --model <model> --api-key
rsia provider add <template-id> --model <model> --from-env OPENROUTER_API_KEY
rsia provider add custom --base-url https://api.example.com/v1 --model <model>
rsia provider add <template-id> --model <model> --set-default
```

Omit the value after `--api-key` to be prompted without echoing. Passing the value inline puts
it in your shell history, so prefer `--from-env` or the prompt. `--no-secret` records an
endpoint that needs no credential. `--store` writes to the encrypted store instead of the
keychain. `--set-default` also updates the `[model]` pair in the same step.

Authenticate. `provider login` starts an OAuth flow and stores the resulting session; this is
for endpoints that use OAuth rather than a static key:

```bash
rsia provider login <provider-id>
rsia provider login <provider-id> --device
```

Rotate a static credential without touching the definition:

```bash
rsia provider set-key <provider-id>
rsia provider set-key <provider-id> --from-env OPENROUTER_API_KEY
```

`login` is OAuth: it opens a browser or uses a device-code flow and writes a token bundle.
`set-key` is static credential rotation: it replaces the stored value at the provider's
existing `secret_ref` and leaves the provider definition unchanged. Use `set-key` when an API
key changes; use `login` when the endpoint issues OAuth tokens.

Verify the connection with one real request:

```bash
rsia provider test
rsia provider test --provider <provider-id> --model <model>
```

Choose the deployment default:

```bash
rsia provider default <provider-id> --model <model>
```

Remove a definition, or clear credentials independently:

```bash
rsia provider logout <provider-id>
rsia provider clear-key <provider-id>
rsia provider remove <provider-id>
```

`logout` deletes a stored OAuth session. `clear-key` deletes the stored credential
idempotently, so running it when nothing is stored still succeeds. `remove` deletes the
provider definition and clears its credential together. `logout` and `clear-key` act on the
reference already recorded for that provider; they do not rewrite the definition.

## Choosing a model

The default pair in `[model]` is the single place that resolves an unspecified model. A turn
that names no provider or model uses that pair. Model rows are the authority for context
window and output limit, so a model added without limits cannot be used for budgeting.

Provider configuration is checked when it is applied. Unknown keys, a duplicate provider id,
or a malformed base URL are rejected rather than ignored, which keeps a typo from silently
creating a provider that nothing reads.

## Checking the setup

`rsia provider test` sends a short request and prints the verdict: whether the endpoint
answered, how long it took, the token usage it reported, and why the response ended. If the
test fails, `rsia doctor` checks the data root, the configuration, the credential store, and
the daemon socket, and each failure names a command you can run next.

A provider can be defined without a credential for an endpoint that needs none. If a
credential is expected but missing, the failure appears at request time as an authorization
error, not as a silent fallback to another provider.
