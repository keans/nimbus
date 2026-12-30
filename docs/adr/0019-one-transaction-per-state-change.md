# 0019. One transaction per state change, including the map version

- Status: accepted
- Date: 2026-12-29
- Amends: [0007](0007-server-storage-bbolt.md), [0017](0017-managed-auth-keys.md)

## Context

The server first gained one store method per combination of writes (`PutNodeAndAuthKey`, `DeleteNodeAndRevoke`). It then persisted the new map version in a second transaction. That meant two disk syncs per registration or removal, both while holding the server mutex that every poll needs. A crash between the two writes could also leave a stored change without a version bump.

Auth keys had a similar gap. A registration read the key in one transaction and wrote it in another, so revoking a key had to take the server mutex to avoid losing the revocation.

## Decision

We will give the store a small transaction API: `Store.Update(func(*store.Tx) error)`, with `Tx` methods to put and delete nodes, read and write auth keys, record revocations and set the map version. bbolt serialises writers, so a read followed by a write inside one `Update` cannot interleave with another.

The server makes every map-visible change through `commitLocked(fn)`. It runs `fn` and writes the next map version in the same transaction. Only after the transaction commits does it publish the version to waiting pollers. Changes that store nothing but the version, such as a node going online or offline, use the same path.

A registration from an unknown node checks its auth key, counts one use and stores the node, all in that one transaction. Revoking an auth key reads and writes it in one transaction and no longer takes the server mutex.

## Consequences

- One disk sync per registration or removal instead of two, with a shorter hold on the server mutex.
- A stored change and its version bump are never seen apart, and a failed transaction publishes nothing.
- A new combination of writes needs no new store method.
- Callers must not do slow work inside `fn`, because bbolt allows only one writer at a time.
