# 0023. Optional YAML config file, read with cleanenv

- Status: accepted
- Date: 2026-12-29
- Amends: [0004](0004-kong-cli.md)

## Context

The server alone has more than a dozen flags. Systemd units and shell scripts with long command lines are hard to read and to review. Environment variables help, but they are not a reviewable file either.

## Decision

- The global flag `--config` (`NIMBUS_CONFIG`) names an optional YAML file (`.yaml` or `.yml`). There is no default path: without the flag nothing is read.
- The file is read with [cleanenv](https://github.com/ilyakaznacheev/cleanenv) into typed structs (`cli.FileConfig`). Before that, a strict `yaml.v3` pass rejects unknown keys, so a typo fails with its line number instead of being ignored. Only YAML is accepted, so that every format gets the same strictness.
- **Keys are the flag names.** Top-level keys are the global flags. The `server:` section feeds `server`, `nodes` and `authkeys`; the `agent:` section feeds `up`, `service`, `down`, `status` and `keygen`. A key that a command does not have is ignored for that command.
- The values reach kong through a resolver, so kong still parses and validates them like command-line input. **Precedence:** command-line flag, then `NIMBUS_*` variable, then config file, then the remembered agent settings (ADR-0021), then the built-in default. The resolver skips a flag whenever one of its environment variables is set, because kong would otherwise let a resolver win over the environment.
- The file is located before kong parses, by scanning the arguments for `--config` and then `NIMBUS_CONFIG`, because resolvers are fixed when the parser is built. kong also declares the flag, for `--help` and to check that the file exists.
- **No secrets in the file.** There are no keys for `join` or `auth-key`; `join-file` and `auth-key-file` point to 0600 files instead. Because of that the config file itself needs no special permissions.
- `docs/nimbus.example.yaml` documents every key, and a test parses it.

## Consequences

- kong stays the only CLI parser (ADR-0004). cleanenv is used only to read the file.
- A new flag also needs a field in `ServerConfig` or `AgentConfig` to be settable from the file. The strict check catches a key that is missing from the struct, not a struct that is missing a flag.
- A boolean or number in the file can only set a non-zero value. `false` or `0` means "not set", which matches every current default.
