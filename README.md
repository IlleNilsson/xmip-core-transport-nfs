# xmip-core-transport-nfs

NFS transport: one file on an export is one Stream — NFS version 3 over ONC RPC on TCP, against a server or the in-process one this crate carries. A technology of [xmip-core-transport](https://github.com/IlleNilsson/xmip-core-transport).

A Send Location creates, writes and commits on a connection kept per server (`transport::Pool`), each export mounted on it once. Until 2026-09-27 every file mounted and unmounted. A send writes the Message a `WRITE` at a time as it is read from the Ledger, never whole in memory, then commits (`Sending::Streamed`, 2026-10-19), and a receive hands over no more files of a listing than the runtime has room for.

A Receive Location lists, reads and removes on the same kept connection, the export mounted on it once. Until 2026-09-28 every receive mounted and unmounted.

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle. A receive lists the export (`READDIR`) and hands each file back unread; its body looks the file up on its first read and reads it a `READ` at a time as the runtime asks, never whole in memory, until the server says it is the end. `Accepted` removes it (`REMOVE`) unless `delete_after_retrieve = false`. `Refused` leaves it where it lies, whatever the setting: a refusal at a transport gate keeps nothing in Xmip, so the file is the only copy. This Location does not receive it again while it is unchanged — the size and modification time the attributes of a `LOOKUP` carry, taken when it is refused and asked again only of a refused name a listing still shows, since `READDIR` gives names alone; written again, it is a new arrival. A server that answers a `LOOKUP` without attributes has a refused file received, and refused, again on every receive — never lost. What is remembered as refused is the node process's: a node started again receives a refused file once more, and refuses it again. `Failed` leaves it, and the next receive lists it again. The connection is locked for one call and its reply, never across a file. Until 2026-10-02 a receive read and removed every file before handing it back.

A send target is read by `net::Target` in [xmip-core-library-net](https://github.com/IlleNilsson/xmip-core-library-net), the one reading of a URI every technology calls: scheme, authority, path and decoded query. Until 2026-09-28 it was read through the transport capability's `socket::target`, which split it on its first slash and left the query in the path.

## What a send writes

A Send Location's address is the server, and every send names the empty target (`Configured::own_target`, `transport::destination::OWN`): the export its `export` setting names. Each Message is written there as one file, named as the file family names a file, written once in the transport capability (`transport::file_name::Naming::placed`; ADR-0024, amendment 2026-12-02): the name the Message was received under, `file.name` in its context; where it carries none, the Send Location's `name` pattern, `{message}` in it the Message's identifier; or the identifier alone. A name naming a path rather than a file of the export (`..`, `sub/order.edi`) is refused in words, permanently, and nothing is written. A file already of the name is written over: two Messages received under one name leave the last one's file. A test or a tool that sends bytes it holds names the file itself, a name alone or `nfs://host:2049/export/name`. Until 2026-12-02 a Send Location wrote every Message to a file named after the server's address, each over the one before (open problem 172).

```toml
[[applications.send_ports]]
name = "Billing"
address = "nfs://files.example:2049"
[applications.send_ports.settings]
export = "/srv/billing"          # /srv/billing/order-1001.edi, for order-1001.edi dropped in
name = "order-{message}.edi"     # /srv/billing/order-<identifier>.edi, for one received otherwise
```

## The declaration

What a Location of this technology is configured with is two `const`s in its `declaration` module, `src/declaration.rs`, beside the code, which `Configured` reads (ADR-0064, amendment 2026-11-26): `declaration::SETTINGS`, `export`, `delete_after_retrieve`, the capability's `name` (`transport::file_name::PATTERN`), `machine`, `uid`, `gid` and `timeout`, and `SCHEMES`, `nfs`; `delete_after_retrieve`'s default, `declaration::DELETE_AFTER_RETRIEVE`, and the kind an `AUTH_UNIX` id is are declared there too, and a transport takes the default from there. Built with its `declaration` feature alone (`--no-default-features --features declaration`), the crate is those and nothing more: its code and every crate the code is built on are behind the default feature. So the library the surfaces load carries it without the code, through the gathering crate xmip-core-declaration (open problem 48), and the language server and the desktop suggest and check an NFS Location's settings though no node in their process loaded the technology. `test/Declaration.Test.ps1` in the estate holds that the declaration builds nothing the transport capability does not.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`IlleNilsson/.github@v1`.
