# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.

# [2.1.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.0.0...@netkitty/codec@2.1.0) (2026-11-26)


### Bug Fixes

* **codec:** annotate inferred and computed fields, declare constant fallbacks as defaults ([c7953e3](https://github.com/myq1991/netkitty/commit/c7953e3fac0ac8fa687872d044b2cd81e624ab74))
* **codec:** build the IGMPv3 query from its own fields and compute the IGMP checksum ([07bc9a7](https://github.com/myq1991/netkitty/commit/07bc9a75581fe0269ee77051de22a8d206c71bea))
* **codec:** compute auto fields only when left out, and find the IP layer for pseudo-headers ([f3b2571](https://github.com/myq1991/netkitty/commit/f3b25717506353ed47f9178dbbf760924409e88e))
* **codec:** compute PIM, EIGRP, NHRP, VRRP and OSPF checksums when left out ([5d82eda](https://github.com/myq1991/netkitty/commit/5d82eda00616f9b4abe105c2051c5248f4382a8e))
* **codec:** compute RSVP and CDP checksums, write their explicit lengths as given ([3f0c6fa](https://github.com/myq1991/netkitty/commit/3f0c6faa7a609d00a503331f2da76906bcfd0fe5))
* **codec:** compute the BFD, CMS, CoAP and IEC 104 lengths when left out ([59be323](https://github.com/myq1991/netkitty/commit/59be32306a0d40e21e7162ef5c9105603230fd4c))
* **codec:** compute the SCTP CRC32c and the DCCP checksum when left out ([58311cb](https://github.com/myq1991/netkitty/commit/58311cbfb951786e87fa2e218fce39074786ed5d))
* **codec:** compute the Sercos III, DNP3 and C37.118 checks when left out ([a73343b](https://github.com/myq1991/netkitty/commit/a73343b68a4e6db4bba0aab3bbb72cfe8ab51824))
* **codec:** compute TLS record lengths when left out ([2183575](https://github.com/myq1991/netkitty/commit/21835752dc1140808dc9f0e1b1a5c74d60b5ca11))
* **codec:** leave the IPv4 pseudo-header out of the VRRP v3 checksum (RFC 9568) ([3a0487e](https://github.com/myq1991/netkitty/commit/3a0487e64fa54cb4284cd4c87d3d2dc0ac50b990))
* **codec:** let every decoded IEC 104 I-frame tree pass encode validation ([abac0b8](https://github.com/myq1991/netkitty/commit/abac0b886971274d531c3b2e83c285282d8770d2))
* **codec:** zero-fill a DCCP header up to the Data Offset computed for it ([a521722](https://github.com/myq1991/netkitty/commit/a521722ab35c654935a4f58962ddb71f76ee01e7))


### Upgrade note

Encode now computes a length, count or checksum only when the field is left out: a caller that passes
`0` to mean "compute it" (as `ipv4.checksum: 0` / `udp.length: 0` used to allow) must leave the field
out instead. Read "Behaviour changes" below before upgrading.

### Behaviour changes (check before upgrading)

#### An explicit value is never recomputed
- An `autoCalculated` field is computed only when it is **left out** of the input. Any value you give,
  **0 included**, is written as given. Before, many fields treated 0 as "compute": `ipv4.hdrLen` /
  `length` / `checksum`, `ipv6.plen`, `ipv6-hopopt.len`, `tcp.hdrLen` / `checksum`, `udp.length` /
  `checksum`, `icmp.checksum`, `icmpv6.checksum`, `ah.payloadLen`, `tpkt.length`, `cotp.li`,
  `stun.messageLength`, `ipfix.length`, `goose.length`, `sv.length`. Code that passes `0` to mean
  "calculate it" now sends 0; leave the field out instead.
- On an integer field, `null` is coerced to 0 (so it counts as a given 0) and `''` fails validation. On
  a hex string field, `''` and `null` count as left out.
- A captured UDP datagram with checksum 0 ("no checksum", RFC 768) now re-encodes to its own bytes
  (it used to get a computed checksum).
- `bgp.length` minimum 19 → 0 and `ptp.messageLength` minimum 34 → 0: a shorter value is written as given
  with a warning (`Length should be at least 19` / `Message length should be at least 34`) instead of
  failing validation.

#### encode() no longer changes its input
- `encode()` validates a deep copy (`structuredClone`, Node.js 17+) of each input, so Ajv defaults
  (`tpkt.version`, `cotp.pduType`, …) and type coercion (`'102'` → `102`) no longer appear in the objects
  you passed. Code that read defaults back from its own input after encoding must read the decoded
  result instead.

#### Checksums over the right IP layer
- TCP, UDP and ICMPv6 take their pseudo-header from the nearest IPv4/IPv6 layer beneath, so a checksum
  behind AH or an IPv6 extension header is now correct (it was 0 behind AH). With no IP layer beneath, a
  warning is recorded (`Cannot compute … checksum: no IP layer beneath …`). ICMPv6 inside an
  IPv6-in-IPv6 tunnel now uses the inner header.

#### Newly computed fields (when left out; all now `autoCalculated`)
Before, each of these was written as 0 when left out.
- Internet checksums: `igmp.checksum` (the IGMP message), `pim.checksum` (whole message; a Register
  covers its first 8 bytes; over IPv6 with the pseudo-header, next header 103), `eigrp.checksum`,
  `rsvp.checksum`, `nhrp.checksum`, `vrrp.checksum` (v2 and v3 over IPv4 over the message, RFC 9568;
  v3 over IPv6 with the pseudo-header, protocol 112), `ospf.checksum` (OSPFv2: the packet without the
  64-bit authentication field; 0 for cryptographic authentication, RFC 2328 D.4.3), `dccp.checksum`
  (pseudo-header protocol 33, header, and the data CsCov selects), `cdp.checksum` (the Internet checksum
  as Cisco computes it for an odd length, matching Wireshark).
- CRCs: `sctp.checksum` (CRC32c over the packet, least significant byte first), `sercos3.crc32`
  (CRC-32 over the Ethernet header and Sercos bytes 0–1, little-endian; needs an Ethernet layer
  directly beneath, else 0 with an error), `dnp3.headerCrc` (CRC-16/DNP over octets 0–7),
  `c37118.chk` (CRC-16/CCITT-FALSE over the frame before CHK).
- Lengths: `ospf.packetLength`, `bfd.length` (24 + authentication section), `cms.frameLength` (bytes
  after the 4-byte header), `dnp3.length` (5 + user-data octets, excluding block CRCs), `coap.tokenLength`,
  `length` of tls-alert / tls-appdata / tls-ccsp / tls-handshake / tls-heartbeat (this record only),
  `tls-handshake.handshakeLength`, `tls-heartbeat.payloadLength`, `apduLength` of IEC 104 I, S and U
  frames.
- `c37118.framesize` left out now counts the 2-byte CHK when CHK is also left out (it added 0).

#### Other encode changes in these protocols
- IGMPv3 Query: its body is emitted from its own fields (type 0x11 with any of `resvSQRV`,
  `qqic`, `numSources`, `sources` given), not from the IP Total Length, so a left-out `ipv4.length` no
  longer drops the sources. A type 0x11 message with no v3 field is an 8-byte v2 query, whatever the IP
  length says.
- `rsvp.length` is written as given (below 8 is flagged; it used to be raised to 8); left out it is
  the bytes actually written, not the sum of the object lengths. `rsvp.objects[].length` and
  `cdp.tlvs[].length` given as 0 are written as 0 (they were recomputed).
- DCCP with `dataOffset` left out: the header is zero-filled up to the computed Data Offset (a crafted
  header that was not a multiple of 4 octets grows to the next one).
- IEC 104 I-frame with `apduLength` left out: information objects are spaced by the size of the first
  object written (they were spaced by the given APDU length).
- A left-out TLS `appData` or heartbeat `payloadMessage` writes nothing (it wrote one 0x00 octet).
- Layers built from empty data (plus the discriminator `allowedNextLayers` gives) now re-decode as
  themselves: dnp3, coap, c37118, every tls-* record, IEC 104 I and S frames.

#### Schema representation (`CODEC_SCHEMAS`)
- `autoCalculated: true` added to the demux fields encode infers from the next layer
  (`eth` / `vlan` / `hsr` / `snap` `etherType`, `gre` / `geneve` `protocolType`, `ipv4.protocol`,
  `ipv6.nxt`, `ipv6-hopopt.nxt`, `ah.nxt`), to `snap.oui` (derived from `ouiProtocol`) and to
  `rdp.length` (always 8 for the Negotiation structure).
- `default` added where encode already fell back to a protocol constant, so editors can show it:
  `ipv4.version` 4, `ipv6.version` 6, `ipv4.flags.df` 1, `gelf.magic` `'1e0f'`, `http2.preface` (the
  connection preface), `llc.control` `'03'`, `gtpv2.flags.version` 2, `isakmp.version.major` 2,
  `l2tp.flags.version` 2, `pppoe-disc.type` 1 / `version` 1, `r-session.commonHeaderId` 0x80 /
  `version` 1, `rtcp.version` 2, `kerberos.msgType` 0x6a, `ldap.protocolOpTag` 0x60, `snmp.pduType`
  0xa0, `snmp.variableBindings[].valueType` 0x05, `pim.version` 2, `rsvp.version` 1, `vrrp.version` 2 /
  `type` 1 / `adverInt` 1, `bfd.version` 1, `c37118.sync.version` 1, `cms.protocolType` 1. Encoded
  bytes are unchanged; a field filled from its default is no longer reported as `'Not Found'`.
- Protocol signatures now have a `default`, so a layer built from empty data is recognised again:
  `dnp3.start` `'0564'`, `c37118.leadIn` `'aa'`, `coap.version` 1, the TLS records' `contentType`
  (21 alert, 23 appdata, 20 ccsp, 22 handshake, 24 heartbeat) and `version` `'TLS1.2'`,
  `tls-ccsp.change_cipher_spec_message` `'01'`, `startByte` 104 on IEC 104 I / S / U frames.

#### IEC 104 I-frame item schemas (decoded trees now always pass encode validation)
- Item variants that disagreed with what decode fills are corrected: type 40 (M_EP_TF_1) no longer
  requires SIE/SIF (type 39's fields); type 38 (M_EP_TD_1) uses `Milliseconds_16` / `Milliseconds_56`
  instead of `Milliseconds`; type 70 (M_EI_NA_1) uses `COI_R` / `COI_I` instead of `COI` / `LPC`; type 101
  (C_CI_NA_1) uses `RQT` instead of `RQI`. Inputs written against the old names fail validation.
- Time fields of the 21 time-tagged variants accept their full wire range (milliseconds 0–65535, minutes
  0–63, hours 0–31, day 0–31, month 0–15, year 0–127); a captured out-of-calendar time (day or month 0)
  re-encodes instead of throwing.

### Additions
- `BaseHeader` (for custom codecs): protected `isLeftOut(field)` (the left-out test every computed field
  uses), `nearestIPModule()` and `ipPseudoHeader(protocol, upperLayerLength)`.

### Known limitations
- Not computed: OSPFv3 checksums, the DNP3 per-block data CRCs (kept verbatim in `payload`), IEC 104
  `numberOfObject` (not derived from the item count). tls-handshake still writes its 6-byte hello
  skeleton when `messagedata` is left out. A tcp → IEC 104 U-frame built from empty data does not
  re-decode as a U-frame.
- IPv4 does not bound its payload by Total Length, and Ethernet padding after an 802.3 / LLC payload
  decodes as a trailing layer; a left-out length or checksum then counts the padding.
- Where a given length positions what follows (QUIC connection IDs, S7comm parameter/data, Diameter AVPs,
  AMQP frame end, …), an explicit length that disagrees with the data reshapes the packet the way decode
  would read it.





# [2.0.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@1.2.1...@netkitty/codec@2.0.0) (2026-11-26)


### Bug Fixes

* **codec:** do not write inferred discriminators back into encode input ([4a44c65](https://github.com/myq1991/netkitty/commit/4a44c65643b9e6b7be6d7da6a44f4f5de54f937b))
* **codec:** keep an IEC 104 U-frame controlField when apciType is left out ([6adde45](https://github.com/myq1991/netkitty/commit/6adde45e71250cc8f414c1049910211865d03b76))
* **codec:** keep bytes trailing a GOOSE PDU or a plain SOCKS4 request intact ([3c314f8](https://github.com/myq1991/netkitty/commit/3c314f80093e46adb6e71c0f158f951f010dc3c1))
* **codec:** make every decoded tree re-encodable ([26b298f](https://github.com/myq1991/netkitty/commit/26b298f9f3ab0a0882737356d64364db2fb68de8))
* **codec:** reject unknown control values instead of silently encoding nothing ([9b832f8](https://github.com/myq1991/netkitty/commit/9b832f8d23129349d46c61b9d37e120268f93c89))
* **codec:** treat missing optional encode data as empty and name the failing field ([0ce131a](https://github.com/myq1991/netkitty/commit/0ce131adaffc397d6cffb02678fa946e3da96122))


### Features

* **codec:** annotate read-only, auto-calculated and byte-aligned schema fields ([0aa78e3](https://github.com/myq1991/netkitty/commit/0aa78e3ae77c67fbc27b45a8d17d2173ce291e81))
* **codec:** compile schema validators lazily and locate validation errors ([7c0b81d](https://github.com/myq1991/netkitty/commit/7c0b81db006bafd2c9e745bca922cdef5e453509))
* **codec:** complete the editor layer graph and infer omitted discriminators ([fae632a](https://github.com/myq1991/netkitty/commit/fae632a36d4220776ecaae693cd8d6765c8f37aa))
* **codec:** grade recorded errors by severity ([843381a](https://github.com/myq1991/netkitty/commit/843381a5f454805c4e5abe296cbd4f99c2ea0ad2))
* **codec:** validate address and number-string fields by format ([f828f4d](https://github.com/myq1991/netkitty/commit/f828f4d57b3faa895b727447d4eb669372ce6a34))


### BREAKING CHANGES

* **codec:** encode() rejects ipv4/ipv6/mac fields that are not valid
addresses and bigint fields that are not integer strings
(CodecSchemaValidateError, keyword format / pattern).

### Behaviour changes (check before upgrading)

#### encode() input validation (throws `CodecSchemaValidateError`)
- Address and number-string fields are validated by what they are. Any string field whose
  `contentEncoding` is `ipv4` / `ipv6` / `mac` now gets `format: 'ipv4' | 'ipv6' | 'mac'`, and a `bigint`
  field gets `pattern: '^(-?[0-9]+|0[xX][0-9a-fA-F]+)$'`. Input that used to pass — `ipv4.sip = 'abcdefg'`,
  `sv.seqASDU[].refrTm = 'test'` — now throws (keyword `format` / `pattern`). IPv4 octets with leading
  zeros (`010.0.0.1`) are still accepted.
- `gelf.form` is an enum `['chunked', 'gzip', 'uncompressed']`; an unknown or empty form now throws
  (it used to encode a 0-byte GELF layer). Leave it out to infer it.
- The record-level `version` of tls-alert / tls-appdata / tls-ccsp / tls-handshake / tls-heartbeat is an
  enum (the version names, or `'0'`).
- Constraints were removed where decode could produce a value that encode then rejected (no value accepted
  before is rejected now): `ipv4.hdrLen` minimum 20 → 0; `arp.opcode` enum `[1,2,3,4]` → integer 0..65535
  (type `number` → `integer`); `socks4.command` / `socks4.status` / `eapol.packetType` enums removed;
  `snmp.version` / `errorStatus` / `errorIndex` and `ldap.messageID` unbounded; `goose.goosePdu.gocbRef` /
  `datSet` / `goID` maxLength removed (encode still reports over-long values); `sv.svPdu.noASDU` minimum
  1 → 0; `rsvp.length` minimum 8 → 0; tls-alert `length` maximum 255 → 65535;
  tls-handshake `handshakeLength` maximum → 16777215.
- IEC 104 Double Command (type 46) item variant required `SCS`; it now requires `DCS`.

#### `CodecSchemaValidateError`
- New properties: `layerId`, `layerIndex` (position in the `encode()` array), `path` (dotted field path,
  same form as `errors[].path`, e.g. `options[0].kind`), `errors` (Ajv error objects plus `path`).
- `message` is still Ajv's message. Inside item variants (`anyOf`), it is now the message of the most
  specific failure (e.g. `must be integer` at `goosePdu.allData[0].value[0].value`) instead of Ajv's first
  one, which was usually a sibling variant's `must be equal to constant`.

#### `result.errors` / layer `errors`
- Every entry has `severity: 'error' | 'warning' | 'info'` (optional in the type). Decode errors are all
  `error`. On encode: `'Not Found'` (field left out, default used) → `info`; adjusted/flagged but written
  → `warning`; could not be encoded as given → `error`.
- `'Not Found'` is no longer reported for an omitted `etherType` / `protocol` / `nxt` that encode now
  infers (see below). It is still reported (as `info`) for other defaulted fields, and for `etherType` when
  nothing follows that it could be inferred from.
- TLS headers reported `'Not found'`; now `'Not Found'` like every other header.
- Internal exceptions are recorded under the failing field's path instead of `''`
  (`Encode error: …` / `Decode error: …`, severity `error`).
- Errors recorded by packet-level post handlers are now included in `result.errors` (they were dropped);
  a post handler that throws no longer escapes `encode()` / `decode()`.
- New messages: `Unknown TLS version '…', encoded as 0`, `Unknown alert level '…'`, `Unknown alert
  description '…'`, `Unknown handshake type '…'`, `Unknown heartbeat type '…'`, `Unknown APCI type '…'`
  (IEC 104 I/S/U), `Unknown form '…'` (GELF), `Header length should be at least 20` (IPv4),
  `Cannot compute UDP checksum: no IP layer beneath UDP`, `802.3 length … exceeds 1500`,
  `Not Found, extension ignored` (TLS handshake extension without type), `Invalid Structure value, encoded
  as empty` / `Invalid INT64 value` (GOOSE).

#### encode() output for omitted fields
- An omitted parent demux field is filled from the next input layer: EtherType (eth, vlan, hsr, gre,
  geneve, snap), IPv4 `protocol`, IPv6 `nxt` — the value `childDiscriminator()` returns. eth/vlan followed
  by `llc` get the IEEE 802.3 length. Explicit values (including `'0000'` / `0`) are always written as
  given. Before: `0x0000` / `0` plus `'Not Found'`. The inferred value is used for the encoded
  layer only; the input objects passed to `encode()` are not modified.
- Signature fields default to their protocol constants (new schema `default`, applied by Ajv):
  `tpkt.version` 3, `cotp.pduType` 0xF0 and `cotp.eot` true, `s7comm.protocolId` 0x32,
  `rdp.negotiationType` 1, `rtps.magic` `'52545053'`, `bittorrent.pstrlen` 19 / `pstr`
  (`'BitTorrent protocol'`), `isis.irpDiscriminator` `'83'`, `iso-session.spdus` (Give Tokens + Data
  Transfer), `mms.message` `'6100'`. `snap.oui` / `etherType` default from `snap.ouiProtocol`.
- IEC 104 S-frame without `apciType` gets the S-format bit (it got the I-format bit). U-frame: an omitted
  `apciType` leaves `controlField` as given (its default used to overwrite the first control byte), an
  omitted `controlField` is a 4-octet zero word (it was 1 byte), an unknown `apciType` writes a 4-octet
  zero word. An unknown I-frame value no longer writes its format bit into octet 5.
- TCP generic option `{kind: 0 | 1}` is one octet (it was a kind+length pair); `{kind}` without `data` is
  the bare kind+length pair (it threw internally). GOOSE `Structure` without `value` is an empty Structure.
- UDP encoded without an IP layer beneath records a checksum error instead of throwing out of `encode()`.

#### decode() output
- Bytes after a GOOSE PDU (padding, trailer) stay whole in the `raw` layer; the goose layer no longer
  swallows part of them.
- SOCKS4 `domain` is only decoded for a SOCKS4a request (dstIp 0.0.0.x); bytes after a plain request
  go to `raw`.
- A header the fields could not reproduce is left to `raw`: IPv4 with IHL 0 or fewer bytes than its
  header, Ethernet < 14 bytes, 802.1Q tag < 4 bytes, ARP < 28 bytes. (IPv4 IHL 1–4 still decodes as ipv4.)
- IEC 104 types 46 / 47 / 59 / 60 items now include `QU` (it was dropped).

#### Schema representation (`CODEC_SCHEMAS`)
- `vlan.etherType`, `hsr.etherType`: `contentEncoding: 'hex'` added (value format unchanged: lowercase
  4-hex string).
- `arp.sender.mac` / `arp.target.mac`: `contentEncoding` `utf8` → `mac`; `arp.sender.ipv4` /
  `arp.target.ipv4`: `utf8` → `ipv4`. `socks4.dstIp`: `contentEncoding: 'ipv4'` added.
- tls-alert `length` label `'Legacy Version'` → `'Length'`.
- `format` / `pattern` / `enum` / `default` additions listed above.
- New optional annotation keywords (Ajv ignores them; nothing about validation changes):
  - `readOnly: true` on 171 fields in 45 protocols — encode ignores the value (display-only projections
    such as http/sip/ftp/smtp `method`/`statusCode`/…, CMS `serviceDataDecoded`/`serviceDataStrings`, MMS
    and ISO-session metadata; values encode always derives, such as dns `rdlength`, geneve `optLen`).
  - `autoCalculated: true` on 137 fields in 100 protocols — encode computes the value when it is left out
    (or 0 where that is the convention); an explicit value is written as given (`ipv4.length` /
    `checksum` / `hdrLen`, `tcp.hdrLen` / `checksum`, `udp.length` / `checksum`, …).
  - `byteAlignment: 4` on `ipv4.options`, `tcp.options`, `stun.attributes[].value`, `iscsi.dataSegment`.
  - `cms.serviceDataDecoded` gains `properties: {}` and `additionalProperties: true` (it was the only
    object node without `properties`).

#### allowedNextLayers()
- `discriminator` keeps its `{field, value} | null` shape. New entries: `llc` after eth / vlan (null),
  `cotp` after tpkt (null), `s7comm` / `iso-session` after cotp (`{field: 'pduType', value: 240}`), `rdp`
  after cotp (`{field: 'pduType', value: 224}`), `mms` after iso-session (null), `rtps` after udp (null),
  `bittorrent` after tcp (null). `null` now also means "recognized by content / derived by encode", not
  only RawData. `childDiscriminator('cotp', 'rdp' | 's7comm' | 'iso-session')` is no longer null.

#### Performance
- `new Codec()` no longer compiles every schema (≈570 ms → ≈15 ms). Each protocol's validator is compiled
  on its first `encode()` (a few ms each).

### Additions
- Types: `CodecErrorSeverity`, `CodecSchemaValidationIssue`, `HeuristicParent`.
- `BaseHeader`: `heuristicParents` (editor graph only), static `HEURISTIC_PARENTS`;
  `recordError(path, message, severity?)`; protected `encodeOmittedEtherType(field, offset)`.

### Known limitations

Not fixed in this release:
- UDP (and probably other) checksums read the pseudo-header from the immediately previous layer only, so
  UDP behind AH or another extension header gets checksum 0.
- IGMPv3 query: the source list is dropped on encode when `ipv4.length` is left to auto-calculate (it reads
  the IP length before it is computed).
- Lengths / checksums that are written as given and never computed (so not marked autoCalculated): TLS
  record and handshake lengths, IEC 104 apduLength, cms frameLength, dnp3 length / headerCrc, OSPF
  packetLength / checksum, igmp / pim / eigrp / rsvp / nhrp / cdp / vrrp / sctp / dccp checksums,
  bfd length, coap tokenLength, c37118 chk, sercos3 crc32.

Also known (tracked as todo tests):
- IPv4 does not bound its payload by Total Length (bytes after an empty payload decode as a next header).
- Many pre-existing editor-graph edges do not re-decode when built from defaults alone (e.g. tcp → http
  with an empty message; ipv4 → ipv6-hopopt / icmpv6 listed via the shared ipproto namespace but rejected
  by match()).





## [1.2.1](https://github.com/myq1991/netkitty/compare/@netkitty/codec@1.2.0...@netkitty/codec@1.2.1) (2026-09-28)


### Bug Fixes

* **codec:** decode GOOSE allData INTEGER and BIT STRING items without data loss ([eeca0a5](https://github.com/myq1991/netkitty/commit/eeca0a54a942ed84917d37b5df10d77c83d5ad06))





# [1.2.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@1.1.0...@netkitty/codec@1.2.0) (2026-07-23)


### Features

* **errors:** add @netkitty/errors — shared NetKittyError base + ErrorCode ([d5a3405](https://github.com/myq1991/netkitty/commit/d5a3405ee1f812ac92ed3d32478c1bece9bdbd89))
* **errors:** route pcap-core/pcap/analysis/replay/capture errors through NetKittyError ([19b0888](https://github.com/myq1991/netkitty/commit/19b08886f490afaeec3620745e545eb2446b4f83))





# 1.1.0 (2026-07-22)


### Bug Fixes

* **codec:** 派发表单例桶也校验 match()，修 IPv4 protocol=0 误路由 ([fc0acef](https://github.com/myq1991/netkitty/commit/fc0acef44c77bdff5d6b6f9a76a5596a5ad6ff0f))


### Features

* **codec:** add ASN.1 ALIGNED BASIC-PER decode engine for CMS ([155636b](https://github.com/myq1991/netkitty/commit/155636bdf887630d73d0cda7b0290351c12e24d4))
* **codec:** add CMS (China smart-substation communication) framing over TCP:8102 ([bb3f5c5](https://github.com/myq1991/netkitty/commit/bb3f5c53d938670a7b40435c9221efeb669434da))
* **codec:** add HTTP/2, WS-Discovery, Megaco, DHCP-Failover, Teredo, BitTorrent, GELF, SLP, Modbus/UDP, Wake-on-LAN, Marker, GE-SRTP, PCWorx, CODESYS, ADS/AMS, BSAP-IP ([1beeb64](https://github.com/myq1991/netkitty/commit/1beeb64863c31f6172c44c125475bd58a4fa821a))
* **codec:** add IEEE 802.3 LLC bearer layer and STP (spanning tree) ([cfe0116](https://github.com/myq1991/netkitty/commit/cfe01166a7338455c6fb771b54a4df1e535551bf))
* **codec:** add ISO Session layer (MMS stack slice 1) above COTP ([ad47440](https://github.com/myq1991/netkitty/commit/ad474404bc8a8c65d265c1bd0795cd608fd4e339))
* **codec:** add MMS layer (Presentation + MMS PDU) — full TPKT/COTP/Session/MMS stack ([7f4db0f](https://github.com/myq1991/netkitty/commit/7f4db0f943544d5afeb53a5077334c98f762d44c))
* **codec:** add RDP X.224 Negotiation over COTP ([192c92b](https://github.com/myq1991/netkitty/commit/192c92b43086831f8ed62d710a95f259de8c46c4))
* **codec:** add SCTP, SMB1, NFS, QUIC, RTP, RTCP ([eb11476](https://github.com/myq1991/netkitty/commit/eb114764d161276b29bad41025a2859afc1e1f3a))
* **codec:** add SLPv1 (Service Location Protocol v1, RFC 2165) ([a64a95c](https://github.com/myq1991/netkitty/commit/a64a95c3a2676f2dab99be880162dc242f9c9378))
* **codec:** add SNAP, CDP and IS-IS over the LLC bearer ([39cce0f](https://github.com/myq1991/netkitty/commit/39cce0f4fbf37181567fd0e61c7d5a0ff8f447de))
* **codec:** add WebSocket (RFC 6455) frame codec (decode-as) ([d5c3703](https://github.com/myq1991/netkitty/commit/d5c3703ef625621002b1043c6d0da53923987e31))
* **codec:** decode plaintext CMS on port 9102 ([251434b](https://github.com/myq1991/netkitty/commit/251434bc7f2c3bfe5cb9fc7559a1b455915f1785))
* **codec:** extract MMS confirmed service and invokeID for display ([ee5737b](https://github.com/myq1991/netkitty/commit/ee5737b380f0b63bb30b3d436140dbf3bb5753cb))
* **codec:** make COTP expose its payload as a child layer; add S7comm (Siemens S7) ([9ffc3bc](https://github.com/myq1991/netkitty/commit/9ffc3bc11f8b98bcd3cfc914ec812a952477338f))
* **codec:** matchKeys 区间语法 + checkConsistency 多 producer 语义 ([562af6c](https://github.com/myq1991/netkitty/commit/562af6c1e97d693a0274714563a180f3b01804f3))
* **codec:** PER decode 64-bit integers exactly and small BIT STRINGs unaligned ([db55e0a](https://github.com/myq1991/netkitty/commit/db55e0ad8f867a15aa91bdd3ba2071889c6a2842))
* **codec:** PER-decode CMS Associate (SC 1) request; name the Test service ([db22428](https://github.com/myq1991/netkitty/commit/db224285bbceeec1566d092966a04ec863f8999b))
* **codec:** PER-decode CMS AssociateNegotiate request and response ([c116568](https://github.com/myq1991/netkitty/commit/c116568ff6efd48c8690d349647796863a6f3cd3))
* **codec:** PER-decode CMS GetAllDataDefinition request service data ([1cc0a8f](https://github.com/myq1991/netkitty/commit/1cc0a8f0392a400c97ecbc2e8c3e8cb5c1c71643))
* **codec:** PER-decode CMS GetAllDataValues (SC 83) request ([a43e37d](https://github.com/myq1991/netkitty/commit/a43e37dadee876284ab37a8f9433743e29ab92fe))
* **codec:** structure CMS per DL/T 2811-2024 (APCH control code, service code, ReqID) ([63e8d06](https://github.com/myq1991/netkitty/commit/63e8d061ed4a27db516884ec325b5f5a5781448e))
* **codec:** surface ACSE AP-titles from the MMS connection phase ([bd8f7b2](https://github.com/myq1991/netkitty/commit/bd8f7b29a0f0cb65d99e78f88fd693492c730c2e))
* **codec:** surface readable identifiers from M-coded CMS responses ([76952e6](https://github.com/myq1991/netkitty/commit/76952e6e46410ec2955348b70a009ac946272df6))
* **codec:** surface the ACSE APDU type from the MMS connection phase ([120f143](https://github.com/myq1991/netkitty/commit/120f1435ec4a56dd45bedde03fd01fd2ac2a74e9))
* **codec:** surface the ACSE application-context OID from the MMS connection phase ([4f6ce55](https://github.com/myq1991/netkitty/commit/4f6ce5529f866e460d9f12337068be242fefcf01))
* **codec:** surface the MMS initiate parameters from the connection phase ([12858b1](https://github.com/myq1991/netkitty/commit/12858b1d0a379aa8712637b968c5c095b8821a92))
* **codec:** surface the object/variable names referenced by an MMS service ([64321e1](https://github.com/myq1991/netkitty/commit/64321e1244c6dfe9457d74b94c87310b9a4cbf6a))
* **codec:** TCP/UDP 端口 demux 维（tcpport/udpport），一致性跳过启发式子层 ([f48cb10](https://github.com/myq1991/netkitty/commit/f48cb109f25698a1a1ef5f15e7026dbcb3c6eb98))
* **codec:** TLS/IEC104 端口桶 dual 注册（443/2404），编辑器菜单按端口出子层 ([3e625b9](https://github.com/myq1991/netkitty/commit/3e625b9622181156cb179c6a1f4d853230bd2245))
* **codec:** 多链路根——decode(packet, linktype?) 按 pcap DLT 选根层 ([8065ee3](https://github.com/myq1991/netkitty/commit/8065ee322c7c4648a539c3db1604c5cd0ee4b079))
* **codec:** 新增 AH、BGP、EAPOL、ESP、Finger、RIP、Rlogin、SOCKS4、WHOIS 九个协议 ([166ff5c](https://github.com/myq1991/netkitty/commit/166ff5c872fd2b2a6ffb5efd5406b84cb3302489))
* **codec:** 新增 BACnet/IP 协议(楼宇自控,udp:47808) ([68437a7](https://github.com/myq1991/netkitty/commit/68437a7b6b537e44922ad4d43a18138a4264ec99))
* **codec:** 新增 BFD Control 协议(RFC 5880) ([25bb165](https://github.com/myq1991/netkitty/commit/25bb165762ddffe3c1fad938196608e81bad9643))
* **codec:** 新增 C37.118 同步相量协议(IEEE C37.118.2,电力 PMU/PDC) ([54e31c3](https://github.com/myq1991/netkitty/commit/54e31c3c636c27871603eb8ca4d255f15855bba1))
* **codec:** 新增 DHCP 协议(RFC 2131)+ fieldIPv4 积木 ([0f555b1](https://github.com/myq1991/netkitty/commit/0f555b1d3e1c5c55b8bc21b315058e8060b0f890))
* **codec:** 新增 DHCPv6 协议(RFC 8415)——option TLV + relay 体原样保留 ([0170f0b](https://github.com/myq1991/netkitty/commit/0170f0b9273a56f110b3643013ac615e41be2bdd))
* **codec:** 新增 Diameter、ISAKMP/IKE、WireGuard 三个协议 ([6d7b16c](https://github.com/myq1991/netkitty/commit/6d7b16cbb209d0a83a142934e255b6212a1cf44a))
* **codec:** 新增 DNP3 协议(IEEE 1815,电力 SCADA,tcp/udp:20000) ([1540d96](https://github.com/myq1991/netkitty/commit/1540d96be0ec592fd4a273a6ba8c673b4cf6558f))
* **codec:** 新增 DNS 协议(RFC 1035)——名字压缩字节完美往返 ([1cd42bc](https://github.com/myq1991/netkitty/commit/1cd42bc08e52feb761cf8667749bf30a0f147bcf))
* **codec:** 新增 EtherNet/IP、CoAP、MQTT 三协议(并行批次:工业以太+IoT) ([3901ae3](https://github.com/myq1991/netkitty/commit/3901ae3ec6362b9be7414c0505eafd75a3c2eeef))
* **codec:** 新增 GENEVE 隧道协议(RFC 8926)+ protocol-type 驱动内层派发 ([a5a50e1](https://github.com/myq1991/netkitty/commit/a5a50e13a1f2ef36260355b0f397c9a8f7b67987))
* **codec:** 新增 GRE 隧道协议(RFC 2784/2890)——首个 IP 层(proto 47)承载协议 ([afe3334](https://github.com/myq1991/netkitty/commit/afe3334791421bfed49eb5b9144669bf3cdc879d))
* **codec:** 新增 GTP-U 隧道协议(3GPP TS 29.281)+ 内层 IP 递归解码 ([36ab54d](https://github.com/myq1991/netkitty/commit/36ab54d1347df6d053022ddb07991ca11865398b))
* **codec:** 新增 HSR、SMTP、POP3 三个协议 ([5f63406](https://github.com/myq1991/netkitty/commit/5f634062345a0a94f08406f634b741f0f849c6e3))
* **codec:** 新增 IGMP、PIM、EIGRP、RSVP、DCCP、PTP、LACP、MPLS、PPPoE、SSDP、GTPv2-C、RIPng、HSRP、SunRPC、Ident 十六个协议 ([dd0c111](https://github.com/myq1991/netkitty/commit/dd0c111b7ca95b2037dc75c2c5b02f688d862386))
* **codec:** 新增 IMAP、NNTP、IRC 三个协议 ([8f40920](https://github.com/myq1991/netkitty/commit/8f40920f6a508eab08bb2f3ad4b89980b5aee0aa))
* **codec:** 新增 L2TP v2 协议(RFC 2661) ([062e478](https://github.com/myq1991/netkitty/commit/062e47878f513ddca3f455049bd0a10ea04b4e14))
* **codec:** 新增 LDAP、Kerberos、Telnet、Memcached、SOCKS5 五个协议 ([ed17c42](https://github.com/myq1991/netkitty/commit/ed17c42b29d47ecd4979128bddbffcd734925bf0))
* **codec:** 新增 LLMNR 协议(RFC 4795)——DNS 报文格式薄子类 ([87a313d](https://github.com/myq1991/netkitty/commit/87a313d203a6603b968bb1f82f7c2ea4c9de7848))
* **codec:** 新增 mDNS 协议(RFC 6762)——DNS 报文格式薄子类 ([5b77926](https://github.com/myq1991/netkitty/commit/5b77926e5bcaf4b7afcc4ac88f2d1c6be5ed2960))
* **codec:** 新增 Modbus/TCP 协议(工业控制,tcp:502) ([9628891](https://github.com/myq1991/netkitty/commit/96288914a4e778740ea8072200bbc8d4e43dcd56))
* **codec:** 新增 NBNS 协议(RFC 1002)——DNS 子类 + NetBIOS first-level 名字编解码 ([99eacb1](https://github.com/myq1991/netkitty/commit/99eacb129a1468210fe8f29b5cdd01dcf2b3de91))
* **codec:** 新增 NetFlow v5、MySQL、PostgreSQL 三个协议 ([27a8cb6](https://github.com/myq1991/netkitty/commit/27a8cb60533551a763507fbac1c1da7b97d62d96))
* **codec:** 新增 NTP 协议(RFC 5905)——打通 M2 全流水线 ([ff5f645](https://github.com/myq1991/netkitty/commit/ff5f6455c6b3b418719a4778e153049d7631a399))
* **codec:** 新增 OPC UA、Redis 两个协议 ([9c95327](https://github.com/myq1991/netkitty/commit/9c95327978422ecd1e80fc28f071471f1571d3ec))
* **codec:** 新增 OpenVPN、DTLS、XMPP、STOMP、LPD、Gopher、NBSS、iSCSI、LDP、PPTP、WCCP、Babel、POWERLINK、Sercos III、HART-IP、FF-HSE 十六个协议 ([4e4ff1e](https://github.com/myq1991/netkitty/commit/4e4ff1eb44fdd2d480484ef20e55aec68a31cb23))
* **codec:** 新增 OSPFv2 协议(RFC 2328) ([410265e](https://github.com/myq1991/netkitty/commit/410265ecc9324d67e857d9ff611010dcf57614c4))
* **codec:** 新增 PROFINET-RT、EtherCAT、HTTP 三个协议 ([2266267](https://github.com/myq1991/netkitty/commit/2266267285f11b0362cebe9fa852c85e6e7f45c6))
* **codec:** 新增 R-GOOSE/R-SV（IEC 61850-90-5 会话层）Slice 1 ([2534603](https://github.com/myq1991/netkitty/commit/2534603f43dd63c519c7947a5c272be8bce6ef84))
* **codec:** 新增 RADIUS 协议(RFC 2865/2866)——20 字节固定头 + AVP TLV ([263e4aa](https://github.com/myq1991/netkitty/commit/263e4aa8c500cc5d5a5bf43f7edd65410f699a47))
* **codec:** 新增 RMCP/ASF 协议(ASF 2.0 DSP0136 / IPMI 2.0) ([7e1a04f](https://github.com/myq1991/netkitty/commit/7e1a04fee199d2fbee56e60c5bb24abf899f35de))
* **codec:** 新增 sFlow v5、AMQP、Kafka、VNC/RFB、SSH 五个协议(首个大批次) ([d27cad6](https://github.com/myq1991/netkitty/commit/d27cad64e131aeb820aa6eda5eafdcd074c82698))
* **codec:** 新增 SMB2、SMPP、MongoDB、Cassandra CQL、OpenFlow、Git、CAPWAP、LISP、RTPS、OMRON FINS、KNXnet/IP、SLMP、MQTT-SN、NBDS、rsync 十五个协议 ([2708b3d](https://github.com/myq1991/netkitty/commit/2708b3d4c02ffe26079b27cc1ca555786754379f))
* **codec:** 新增 SNMP 协议(RFC 1157/3416,v1/v2c)——手写最小 BER 编解码 ([9c42b59](https://github.com/myq1991/netkitty/commit/9c42b597ffface935a56553b0654a21f67280ef3))
* **codec:** 新增 STUN 协议(RFC 5389)——通用 TLV 属性 + 内容签名匹配 ([87780ac](https://github.com/myq1991/netkitty/commit/87780acc07951c3e0f653100083ab00d9a163e15))
* **codec:** 新增 Syslog 协议(RFC 3164/5424)——<PRI>+文本轻结构化 ([66227fe](https://github.com/myq1991/netkitty/commit/66227fec360ed981d80e70664b32b9eff9af8a61))
* **codec:** 新增 TACACS+、LLDP、SIP 三个协议 ([3a2ea87](https://github.com/myq1991/netkitty/commit/3a2ea87bbe1fd3fe331f29dddd300b34de59a4f6))
* **codec:** 新增 TFTP 协议(RFC 1350/2347)——全 opcode + 端口 69 边界守卫 ([2733880](https://github.com/myq1991/netkitty/commit/27338803c177867570b1836922b8ea13cbf88da1))
* **codec:** 新增 TPKT+COTP、FTP、RTSP 三组协议 ([783b3fd](https://github.com/myq1991/netkitty/commit/783b3fd4b09b4b00db41fc45f1b0f610ce9c3236))
* **codec:** 新增 VRRP 协议(v2 RFC 3768 / v3 RFC 5798) ([65da4c8](https://github.com/myq1991/netkitty/commit/65da4c8961f651f7fce970bdf1a56baa23fa8034))
* **codec:** 新增 VXLAN 协议(RFC 7348)——首个隧道协议,内层以太帧递归解码 ([f3eaf53](https://github.com/myq1991/netkitty/commit/f3eaf53df9d341f9feaec67f14cad9383bc0bbbf))
* **codec:** 新增 Zabbix、StatsD、collectd、Elasticsearch、NATS、MGCP、Skinny、IAX2、GLBP、OLSR、NHRP、IPFIX、OPC UA PubSub、MACsec、Time、FCoE 十六个协议 ([a78b647](https://github.com/myq1991/netkitty/commit/a78b647f1f5f2a85943422d52a61849625f993cc))
* **codec:** 派发支持双层登记（demux 桶 + heuristic 兜底）与确定性优先级 ([9b46233](https://github.com/myq1991/netkitty/commit/9b46233ca4f485237ecd3969a1a1f5b682909e71))
* **monorepo:** 阶段1a 迁移 @netkitty/codec(含 helper+schema) ([4abc60e](https://github.com/myq1991/netkitty/commit/4abc60e03e587c6ee913921e673686958c55d4a8))
* **monorepo:** 阶段3 聚合 netkitty 包 + subpath 兼容 + 根转 workspace root ([6eca06c](https://github.com/myq1991/netkitty/commit/6eca06c8d49148d3494abca74721d3ea65843e0b))


### Performance Improvements

* **codec:** amortize encode buffer growth (doubling + logical length) ([ddbfab0](https://github.com/myq1991/netkitty/commit/ddbfab060aeb3675061e9f695cc4afcbd4a8a375))
* **codec:** resolve encode header constructor via id-to-ctor map ([acfe922](https://github.com/myq1991/netkitty/commit/acfe922a614962505e49b4ca7f5c6bf6ece83c8b))





# Changelog

All notable changes to this package are documented here, following
[Semantic Versioning](https://semver.org/). From the next release onward, entries
are generated automatically from Conventional Commits.

## 1.0.0 - 2026-07-22

First stable release.

- Schema-driven encode/decode of 188 protocol headers — from Ethernet/IP/TCP/UDP
  and the mainstream application layer through a deep bench of industrial/OT
  protocols (Modbus, DNP3, IEC 104, IEC 61850 GOOSE/SV/MMS, S7comm, OPC UA,
  PROFINET, EtherCAT, EtherNet/IP, BACnet and more).
- One executable JSON Schema per header doubles as field tree, byte codec, Ajv
  validator and UI form metadata. Decode never throws; errors accumulate on a
  field-path-addressed list.
