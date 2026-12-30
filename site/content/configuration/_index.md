---
title: Configuration file
weight: 20
---

All flags can be set on the command line, through `NIMBUS_*` environment variables, or in a YAML file passed with `--config` (or `NIMBUS_CONFIG`). Flags win over variables, variables over the file ([ADR-0023](docs/adr/0023-config-file.md)). The keys are the flag names; unknown keys are errors. This annotated example lists every key:

{{< repofile-code "repo/docs/nimbus.example.yaml" "yaml" >}}
