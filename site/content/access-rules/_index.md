---
title: Access rules
weight: 22
---

Without a policy, every node reaches every port on every other node, every approved subnet and every approved exit node. Set one with `nimbus acl set FILE` on the server host or an admin node, and traffic in the mesh is denied unless a rule allows it ([ADR-0038](docs/adr/0038-access-rules.md)). Tags come from `nimbus nodes tags NODE TAG…`; `nimbus acl test FROM TO [PORT]` explains a decision, and `nimbus acl clear` allows everything again. This annotated example shows every kind of rule:

{{< repofile-code "repo/docs/acl.example.yaml" "yaml" >}}
