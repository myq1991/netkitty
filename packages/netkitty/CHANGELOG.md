# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.

# [2.13.0](https://github.com/myq1991/netkitty/compare/netkitty@2.12.0...netkitty@2.13.0) (2026-11-29)

### Dependencies

* Depends on @netkitty/codec 2.13.0 and @netkitty/analysis 2.13.0. Encode problems name their layer
  (`layerIndex`) and kind (`code`, with the two values of a given value that differs from the calculated
  one); GOOSE `numDatSetEntries` is calculated when left out; `allowedNextLayers()` lists the layers decode
  reads by content after tunnels, TLS records and IEC 104 APDUs. See the @netkitty/codec changelog.





# [2.12.0](https://github.com/myq1991/netkitty/compare/netkitty@2.11.0...netkitty@2.12.0) (2026-11-29)

### Dependencies

* Depends on @netkitty/codec 2.12.0 and @netkitty/analysis 2.12.0. Encode now warns when a given length,
  count or checksum differs from what is written; several left-out lengths and counts are now calculated;
  encrypted TLS and IKEv1 content decodes as kept-whole fields. See the @netkitty/codec changelog.





# [2.11.0](https://github.com/myq1991/netkitty/compare/netkitty@2.10.0...netkitty@2.11.0) (2026-11-28)

### Dependencies

* Re-exports @netkitty/codec 2.11.0 and @netkitty/analysis 2.11.0.
  - `netkitty/codec` re-encodes every decoded packet byte for byte, malformed or not: a layer its fields
    cannot reproduce is kept as `raw`, with the reason.
  - LDAP, SNMP, Sampled Values and GOOSE keep the BER forms the capture used; SNMPv3 decodes; SMB over
    NetBIOS on TCP 139 decodes as SMB.
  - Layers built from defaults get usual values (TTL 64, TCP window 65535, Next Header 59, EtherType
    88B5 under 802.1Q/HSR/GRE/GENEVE) and are messages tshark reads as well-formed.





# [2.10.0](https://github.com/myq1991/netkitty/compare/netkitty@2.9.0...netkitty@2.10.0) (2026-11-28)

### Dependencies

* Re-exports @netkitty/codec 2.10.0 and @netkitty/analysis 2.10.0.
  - `netkitty/codec` decodes headers selected by an EtherType under every parent that carries one
    (802.1Q, HSR, SNAP, GRE, GENEVE), where they used to end in `raw`.
  - Every layer the editor's layer graph offers, built from defaults, is now a minimal message that
    decodes back as that layer.
  - IPv6 Hop-by-Hop options beyond a 2048-octet header fail validation.

  See the @netkitty/codec changelog.





# [2.9.0](https://github.com/myq1991/netkitty/compare/netkitty@2.8.0...netkitty@2.9.0) (2026-11-28)

### Dependencies

* Re-exports @netkitty/codec 2.9.0 and @netkitty/analysis 2.9.0.
  - `netkitty/codec` keeps IEC 104 reserved bits through decode and encode, as hidden fields present
    only when they are set.
  - A named TCP option that also carries `kind` now fails validation, and a Window Scale shift above 14
    records a warning on encode.
  - When a discriminator does not match, the error lists the values its variants accept.

  See the @netkitty/codec changelog.





# [2.8.0](https://github.com/myq1991/netkitty/compare/netkitty@2.7.0...netkitty@2.8.0) (2026-11-28)

### Dependencies

* Re-exports @netkitty/codec 2.8.0 and @netkitty/analysis 2.8.0.
  - `netkitty/codec` validates each IEC 104 information object against the variant of its frame's
    `messageTypeId`, through a standard `if`/`then` in the published schema. A value its type does not
    allow now fails at `IOA[i].<field>` instead of being written wrong.
  - IEC 104 VTI now decodes signed (−64…63).
  - IEC 104 DCS/RCS/ES/GS/GC/QL ranges now match their bits.
  - Hop-by-Hop options with values of 128 octets or more are now written with a one-octet length.

  See the @netkitty/codec changelog.





# [2.7.0](https://github.com/myq1991/netkitty/compare/netkitty@2.6.0...netkitty@2.7.0) (2026-11-28)

### Dependencies

* Re-exports @netkitty/codec 2.7.0 and @netkitty/analysis 2.7.0.
  - `netkitty/codec` encode now validates TCP option, GOOSE `allData` and Hop-by-Hop option items
    against the variant their discriminator names, so a value that variant does not allow fails at its
    field path instead of being written wrong.
  - TCP decode now walks each option by its own length octet: options of a kind with no named item
    (MPTCP, TCP Fast Open…) and options with a length that does not fit now decode correctly and
    re-encode byte for byte, with unwalkable octets kept in the new `optionsTrailing`.

  See the @netkitty/codec changelog.





# [2.6.0](https://github.com/myq1991/netkitty/compare/netkitty@2.5.0...netkitty@2.6.0) (2026-11-28)

### Dependencies

* Re-exports @netkitty/codec 2.6.0 and @netkitty/analysis 2.6.0: `netkitty/codec` encode now rejects a
  hex field value that is not an even number of hex digits (`must match format "hex"` at the field's
  path); decoding is unchanged — see the @netkitty/codec changelog.





# [2.5.0](https://github.com/myq1991/netkitty/compare/netkitty@2.4.0...netkitty@2.5.0) (2026-11-27)

### Dependencies

* Re-exports @netkitty/codec 2.5.0 and @netkitty/analysis 2.5.0: IEC 104 I-frames whose APDU length does
  not match their objects are read at the standard element size and keep the extra octets — see the
  @netkitty/codec changelog.





# [2.4.0](https://github.com/myq1991/netkitty/compare/netkitty@2.3.0...netkitty@2.4.0) (2026-11-27)

### Dependencies

* Re-exports @netkitty/codec 2.4.0 and @netkitty/analysis 2.4.0: IEC 104 read commands lose the READ
  octet the standard does not have, and GOOSE keeps `allData` items of unsupported types as `Unknown` —
  see the @netkitty/codec changelog.





# [2.3.0](https://github.com/myq1991/netkitty/compare/netkitty@2.2.0...netkitty@2.3.0) (2026-11-27)

### Dependencies

* Re-exports @netkitty/codec 2.3.0 and @netkitty/analysis 2.3.0: the codec's editor graph
  (`allowedNextLayers`, `childDiscriminator`, `checkConsistency`) now follows the IP version a header
  runs over — see the @netkitty/codec changelog.





# [2.2.0](https://github.com/myq1991/netkitty/compare/netkitty@2.1.0...netkitty@2.2.0) (2026-11-27)

### Dependencies

* Re-exports @netkitty/codec 2.2.0 (the main entry point and `netkitty/codec`) and @netkitty/analysis
  2.2.0, whose decoded trees change shape (Ethernet padding as a `trailer` layer, DNP3 `userData`,
  `ospfv3`, GOOSE encoding hints) — see the @netkitty/codec changelog.





# [2.1.0](https://github.com/myq1991/netkitty/compare/netkitty@2.0.0...netkitty@2.1.0) (2026-11-26)

### Dependencies

* Re-exports @netkitty/codec 2.1.0 (the main entry point and `netkitty/codec`) and @netkitty/analysis
  2.1.0. @netkitty/codec changes what encode writes for computed fields given as 0 — see its changelog.





# [2.0.0](https://github.com/myq1991/netkitty/compare/netkitty@1.2.1...netkitty@2.0.0) (2026-11-26)

### Dependencies

* Re-exports @netkitty/codec 2.0.0 (the main entry point and `netkitty/codec`) and
  @netkitty/analysis 2.0.0 (`netkitty/analysis`), which contain breaking changes. See the
  @netkitty/codec changelog.





## [1.2.1](https://github.com/myq1991/netkitty/compare/netkitty@1.2.0...netkitty@1.2.1) (2026-09-28)

**Note:** Version bump only for package netkitty





# [1.2.0](https://github.com/myq1991/netkitty/compare/netkitty@1.1.0...netkitty@1.2.0) (2026-07-23)


### Features

* **errors:** add @netkitty/errors — shared NetKittyError base + ErrorCode ([d5a3405](https://github.com/myq1991/netkitty/commit/d5a3405ee1f812ac92ed3d32478c1bece9bdbd89))





# 1.1.0 (2026-07-22)


### Features

* **iface:** 新增 @netkitty/iface —— 只读网卡枚举/地址/tx-rx 统计(原生) ([d556876](https://github.com/myq1991/netkitty/commit/d556876b4350083770481d253ff0a9c9a4134550))
* **monorepo:** 阶段3 聚合 netkitty 包 + subpath 兼容 + 根转 workspace root ([6eca06c](https://github.com/myq1991/netkitty/commit/6eca06c8d49148d3494abca74721d3ea65843e0b))
* **replay:** 新增 @netkitty/replay —— 数据包重放与流量生成(原生) ([9032279](https://github.com/myq1991/netkitty/commit/9032279e192afbc908992acfc8f9ab9c739a0467))





# Changelog

All notable changes to this package are documented here, following
[Semantic Versioning](https://semver.org/). From the next release onward, entries
are generated automatically from Conventional Commits.

## 1.0.0 - 2026-07-22

First stable release.

- Aggregate package re-exporting the whole toolkit by subpath: netkitty/codec,
  netkitty/pcap, netkitty/analysis, netkitty/network (capture), netkitty/iface,
  netkitty/replay and netkitty/helper.
