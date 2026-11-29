<p align="center">
  <img src="https://raw.githubusercontent.com/myq1991/netkitty/main/assets/NetKittyLogo.webp" alt="NetKitty" width="180">
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@netkitty/codec"><img src="https://img.shields.io/npm/v/@netkitty/codec?style=flat-square&labelColor=162032&color=2979ff&logo=npm&logoColor=white" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/@netkitty/codec"><img src="https://img.shields.io/npm/dm/@netkitty/codec?style=flat-square&labelColor=162032&color=22c55e&logo=npm&logoColor=white" alt="npm downloads"></a>
  <a href="https://github.com/myq1991/netkitty/blob/main/LICENSE"><img src="https://img.shields.io/npm/l/@netkitty/codec?style=flat-square&labelColor=162032&color=2979ff" alt="license"></a>
</p>

# @netkitty/codec

Schema-driven protocol codec for encoding and decoding packet headers — **189 protocols** across the
whole stack. Every header is one **executable JSON Schema** that
is at once the field tree, the byte-level codec, the input validator, and the form metadata a UI needs.
It is designed backwards from a GUI packet editor — a programmable Wireshark — rather than a
throughput dissector. Pure TypeScript, no native dependencies: it only ever touches an in-memory
`Buffer`, so it runs unchanged in **node and the browser**.

**Protocol coverage** spans link and network layers (Ethernet, VLAN/802.1Q, ARP, IPv4/IPv6,
ICMP/ICMPv6, MPLS, GRE, VXLAN, GENEVE), transport (TCP, UDP, SCTP, DCCP, QUIC), and the mainstream
application layer (HTTP, HTTP/2, TLS/DTLS, DNS/mDNS, DHCP/DHCPv6, MQTT/MQTT-SN, CoAP, AMQP, Kafka,
MongoDB, MySQL, PostgreSQL, Redis, SSH, LDAP, Kerberos, SNMP, NTP, PTP, SIP/RTP/RTCP, RTSP, SMB, NFS,
RADIUS, Diameter, WireGuard, GTP). Its main differentiator is a deep bench of **industrial / OT /
SCADA** protocols: Modbus (TCP/UDP), DNP3, IEC 104, IEC 61850 (GOOSE, Sampled Values, MMS, R-GOOSE),
S7comm, OPC UA (incl. PubSub), PROFINET RT, EtherCAT, EtherNet/IP, BACnet/IP, POWERLINK, HART-IP,
Omron FINS, SLMP, CODESYS, C37.118, SercosIII and GE-SRTP.

> 中文文档见 [README.zh-CN.md](./README.zh-CN.md)。

## Install

```bash
npm i @netkitty/codec
# or use the aggregate package: import {Codec} from 'netkitty/codec'
#   protocol header classes and conversion helpers are all re-exported from netkitty/codec
```

## Quick start

Decode turns raw bytes into an ordered list of protocol layers; encode turns layers back into bytes.
A decoded result is itself a valid encode input, so the two are exact mirrors (read → edit → re-emit).

```ts
import {Codec, HexToBuffer} from '@netkitty/codec'

const codec = new Codec()

// Decode: Buffer → layered result (outermost layer first)
const packet = HexToBuffer('ffffffffffff0011223344550806...')
const layers = await codec.decode(packet)

layers[0]        // {id: 'eth', name: 'Ethernet II', nickname: 'ETH', protocol: true, errors: [], data: {...}}
layers[0].data   // {dmac: 'ff:ff:ff:ff:ff:ff', smac: '00:11:22:33:44:55', etherType: '0806'}
layers[0].errors // [] — per-field errors accumulate here, decode never throws

// Encode: layers → Buffer. Feed the decoded layers straight back to re-emit the packet.
const {packet: rebuilt, errors} = await codec.encode(layers)
rebuilt.equals(packet)   // true for a well-formed packet — decode/encode round-trip exactly
```

Build a packet from scratch by handing `encode` an array of `{id, data}` inputs in outer-to-inner
order; any field you omit is filled from the schema's defaults, and form-string values are coerced.
Defaults are the usual values (IPv4 TTL and IPv6 Hop Limit 64, TCP window 65535); a next header with
nothing after it (IPv6, Hop-by-Hop, AH) is 59, No Next Header, and an EtherType with nothing after it
under 802.1Q, HSR, GRE or GENEVE is 88B5, IEEE 802 Local Experimental (Ethernet keeps 0000).
Lengths, counts and checksums you leave out are computed, and a parent's demux field you leave out — an
EtherType (`eth`/`vlan`/`hsr`/`gre`/`geneve`/`snap`), the IPv4 `protocol`, the IPv6 `nxt` — is filled
from the layer that follows (eth before LLC gets the IEEE 802.3 length instead). A value you do supply,
0 included, is always written as given, so a wrong checksum or length can be crafted on purpose. Leave a
field out to have it computed: on an integer field `null` is coerced to 0 (and written as 0) and `''`
fails validation, while on a hex field `''` and `null` count as left out. `encode` works on copies: the
input objects you pass are never changed.

```ts
const {packet} = await codec.encode([
  {id: 'eth', data: {dmac: 'ff:ff:ff:ff:ff:ff', smac: '00:11:22:33:44:55'}},   // etherType → '0800'
  {id: 'ipv4', data: {sip: '192.168.0.1', dip: '192.168.0.2'}},                // protocol → 17
  {id: 'udp', data: {srcport: 12345, dstport: 53}}
])
```

### Signatures

```ts
class Codec {
  constructor(customCodecs?: CodecModuleConstructor[])           // override/extend built-in headers
  decode(packet: Buffer): Promise<CodecDecodeResult[]>
  encode(inputs: CodecEncodeInput[]): Promise<CodecEncodeResult>
}

type CodecDecodeResult = {
  id: string                 // protocol id, e.g. 'eth', 'ipv4', 'tcp'
  name: string               // human-readable name, e.g. 'Ethernet II'
  nickname: string           // short tag, e.g. 'ETH'
  protocol: boolean          // whether this layer is a real protocol (false for raw payload)
  errors: CodecErrorInfo[]   // {id, path, message, severity}[] — field-path-addressed decode errors
  data: HeaderTreeNode       // the decoded field tree
}

type CodecEncodeInput  = Pick<CodecDecodeResult, 'id' | 'data'> & Partial<Omit<CodecDecodeResult, 'id' | 'data'>>
type CodecEncodeResult = {packet: Buffer, errors: CodecErrorInfo[]}

type CodecErrorInfo = {
  id: string                 // layer id
  path: string               // dotted field path inside the layer, e.g. 'flags.df', 'options[0].kind'
  message: string            // e.g. 'Not Found', 'IPv4 version should be 4'
  severity?: 'error' | 'warning' | 'info'   // always set by the built-in codec, see below
  code?: CodecErrorCode      // the kind of problem, for the kinds that have one, see below
  layerIndex?: number        // encode() only: the index of the layer in the encode() input array
  given?: number | string    // GIVEN_DIFFERS only: the value given
  calculated?: number | string   // GIVEN_DIFFERS only: the value encode calculates for what is written
  tcpContinuation?: boolean  // GIVEN_DIFFERS only: over TCP, the PDU may go on in the next segment
}
```

## Key concepts

### One executable schema, four roles

Each header extends `BaseHeader` and declares a single `SCHEMA` (a `ProtocolJSONSchema`). That one
declaration plays four parts at once:

1. **Field-tree structure** — the shape of the decoded/encoded data.
2. **Codec logic** — every field embeds `decode`/`encode` closures that read and write the shared
   packet buffer through `this.readBytes/writeBytes` and `this.readBits/writeBits` (offsets are
   header-relative; the buffer auto-expands on write, so nothing needs a length pre-pass). Values live
   on `this.instance`, a `FlexibleObject` — a path-tracking proxy whose deep access never throws and
   yields exact dotted field paths (`options[3].kind`) for binding errors to UI inputs.
3. **Input validation** — `encode` validates each input with Ajv against the schema. `useDefaults`
   makes the schema double as a packet template (omitted fields are filled in); `coerceTypes` tolerates
   form-string input. A string field's `contentEncoding` implies its format: `hex`/`ipv4`/`ipv6`/`mac`
   fields carry `format: 'hex'|'ipv4'|'ipv6'|'mac'` and `bigint` fields a numeric `pattern`, in the
   published schema and in the validator alike, so `'abcdefg'` is rejected as an IPv4 address. A `hex`
   value is an even number of hex digits in either case, or `''`; spaces, a `0x` prefix, any other
   character and an odd digit count are rejected (`must match format "hex"` at the field's path), as is
   a number for a hex field that coerces to an odd count of decimal digits. To validate against the
   published schema with your own Ajv, register these formats the same way.
4. **UI form metadata** — custom keywords (`label`, `hidden`, `contentEncoding`) plus `enum`/`min`/`max`
   and `anyOf` + `const` discriminators describe how a form should render each field. An item variant
   requires its discriminator (`option` of a TCP option, `dataType` of a GOOSE `allData` item, `type` of
   a Hop-by-Hop option), so an item is validated against the variant it names and no other; a TCP
   option without a named variant is `{kind, data}` and has no `option`, and a named one has no `kind`. IEC 104 information objects
   carry no discriminator: the frame's `messageTypeId` selects their variant through one standard
   (draft-07) `if`/`then` per type in the frame schema's `allOf`, so each object is checked against its
   own type's variant (`IOA[i].VTI`, say), and a `messageTypeId` given as a string still selects it. Three optional
   annotations tell an editor how `encode` treats a field (annotation only — Ajv ignores them):
   - `readOnly: true` — encode ignores the value, so editing it never changes the bytes (display-only
     projections such as HTTP `method`/`statusCode` or CMS `serviceDataDecoded`, decoded from a
     verbatim field that is the real encode authority; also values encode always derives itself). On an
     object/array it covers every descendant.
   - `autoCalculated: true` — encode computes the value (length, checksum, count, offset, or the demux
     field inferred from the next layer) when it is left out; any value given, 0 included, is written
     as given. E.g. `ipv4.length`, `ipv4.checksum`, `tcp.hdrLen`, `ipv4.protocol`. A given length, count
     or checksum that differs from the value encode calculates for what is actually written gets a
     `warning` at its path, so a stale value is visible before the frame is saved
     (`'Total Length 21 differs from 32, the value encode calculates for what is written; written as given'`),
     with `code: 'GIVEN_DIFFERS'` and the two values as `given` and `calculated` (a number, or a hex or
     text string as the field holds it; never a bigint).
     Values a protocol allows besides the calculated one are not flagged (a UDP checksum of 0 over IPv4,
     an RSVP checksum of 0, …), nor is anything in a layer an IPv4 fragment carries (its lengths and
     checksums count the whole datagram). A PDU over TCP that continues in the next segment is flagged:
     its length counts more than the frame carries (`tcpContinuation: true`, and the message ends with
     `(over TCP, the rest may follow in the next segment)`). A demux field (`etherType`, `protocol`, `nxt`,
     `protocolType`) given explicitly is not flagged either: `checkConsistency()` reports one that does not
     route to the next layer.
   - `byteAlignment: N` — encode zero-pads the field to a multiple of N bytes, e.g. `ipv4.options`
     (4) and `tcp.options` (4).

### Decode never fails; errors accumulate instead of throwing

Malformed packets are first-class input. A field whose bytes are truncated or invalid records an error
via `recordError()` (a `{id, path, message, severity}` entry on the layer's `errors`) and clamps to a
best-effort value — it does not throw. Decode therefore always returns a full best-effort layer list plus
a field-path-addressed error list you can use to highlight problems in a UI. Whatever decode returns is
accepted by `encode` and re-encodes to the captured bytes, byte for byte, malformed or not. A header keeps
what its fields do not model as captured (see Captured encodings); when a layer still cannot reproduce
its bytes — IPv4 with IHL 0, a header cut short, a length its fields would recompute — decode, which
tries encoding the layers whenever one of them recorded an error, leaves everything from that layer on to
`raw`. The `raw` layer's errors then say which header it replaced and why (`'GENEVE could not hold these
bytes, kept as raw: optLen: Option region of 252 octets runs past the 84 present'`). So read → edit →
re-emit never dead-ends and never changes a byte you did not edit.

`severity` grades each entry: every decode error is `error`; on encode, a field left out (`'Not Found'`)
that fell back to its default, or that the protocol lets be absent and is not written, is `info`, a value
encode adjusted or flagged but still wrote (clamped to its range, IPv4 version ≠ 4, a checksum with no IP
layer to compute it from) is `warning`, and a value that could not be encoded as given (an internal
failure, an unknown name such as a TLS alert level) is `error`.

The entries of `encode()`'s `errors` name their layer by `layerIndex`, the index in the input array (the
one a `CodecSchemaValidateError` gives), so two layers of one protocol (the outer and the inner UDP of a
VXLAN frame) are told apart; those recorded after every layer is encoded, such as checksums, carry it
too. A decode result keeps each layer's problems in that layer. `code` names the kind of problem where it
has one, so a caller need not match `message`, whose wording may change (a change is noted in the
changelog); problems of other kinds have none:

| code | problem |
| --- | --- |
| `NOT_FOUND` | message `'Not Found'`: a field left out of an encode input, or missing from the decoded bytes |
| `GIVEN_DIFFERS` | a given length, count or checksum differs from the value encode calculates (`given`, `calculated`, `tcpContinuation`) |
| `REQUIRED_LEFT_OUT` | a field the protocol requires, left out of an encode input and not written: a GOOSE `goosePdu` field (`gocbRef`, `timeAllowedtoLive`, `datSet`, `t`, `stNum`, `sqNum`, `confRev`, `allData`; `numDatSetEntries` too when the goosePdu was captured without it) or an SV ASDU field (`svID`, `smpCnt`, `confRev`, `smpSynch`, `sample`) |
| `NO_OCTETS` | an encode input layer that wrote no octets (an MPLS layer with no label entry, say), which decode cannot find |
| `UNKNOWN_PROTOCOL` | an encode input whose id names no codec |
| `EXCEPTION` | a field's decode or encode failed with an exception (`'Decode error: …'`, `'Encode error: …'`) |

A field left out is either filled — its default, or the value encode calculates — so the layer decodes
back, or encode reports why it cannot: the GOOSE and SV fields above (a captured message without one
re-encodes as captured), a savPdu of no ASDU, a SOCKS4 `version` that contradicts `messageType` (left out
it follows it), an SNMP PDU Body under an RFC 3416 PDU type, a PostgreSQL startup message whose body is
not one, an ISO Session SPDU Identifier decode does not read. GOOSE `numDatSetEntries` left out is the
number of `allData` items written; `goID`, `simulation` and `ndsCom`, which IEC 61850-8-1 lets be absent,
are not written when left out and decode reads a goosePdu without them with no error.

The only deliberate fast-fail is the validation at the `encode` entry point: the Ajv shape check, then
any rule a header states that its schema cannot (IPv6 Hop-by-Hop options must fit the 2048-octet header
its 8-bit length allows; such a failure has `keyword` `maxHeaderLength`). It throws a
`CodecSchemaValidateError` that names the input: `layerId` and `layerIndex` (its position in the `encode`
array), `path` (same dotted form as `errors[].path`) and `errors` (Ajv's error objects); `message` is
Ajv's message for the most specific failure, except that a variant discriminator lists the values its
variants accept (`must be one of 'EOL', 'NOP', …`) and a property the variant does not have (declared
`{not: {}}`, like a named TCP option's `kind`) reads `must not be present`.

```ts
try {
  await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: 'abc'}}])
} catch (e) {
  if (e instanceof CodecSchemaValidateError) e.layerId + '.' + e.path   // 'ipv4.sip'
}
```

### RawData is the catch-all

Decode walks the packet and, for each layer, selects the first header whose demux value or content
heuristic matches at the current offset, then advances and recurses until the packet is consumed.
`RawData` is the forced final fallback and always matches, so unknown or malformed trailing bytes simply
become a `raw` layer and decode can never dead-end.

### Padding and trailers

IPv4 (Total Length), IPv6 (Payload Length), an Ethernet / 802.1Q 802.3 length and the GOOSE / Sampled
Values Length bound the payload they carry, and an Ethernet/IPv4 ARP packet ends after its 28 octets. Bytes past that end — Ethernet padding up to the 60-octet minimum frame, or a trailer a device
appended — are not given to the layers above; they become a `trailer` layer at the end of the list
(`{data: '<hex>'}`, `protocol: false`). A length of 0, one longer than the bytes captured, or one shorter
than its own header sets no bound. On encode, `trailer` bytes are written after every other layer and
after every computed length and checksum, so a left-out length or checksum never counts them; append
`{id: 'trailer', data: {data: '0000…'}}` to pad a frame you build.

### Captured encodings

Where a protocol allows more than one byte form for the same value, decode keeps what the capture used
so re-encode reproduces it. GOOSE records BER length forms and INTEGER widths that are not minimal in a
hidden `encoding` node (on `goosePdu` and on each `allData` item); encode uses them while the value still
fits and falls back to the minimal form otherwise, and a tree without them encodes minimal. Content encode
would write otherwise — a BOOLEAN TRUE as FF (BER allows any non-zero octet; `simulation`, `ndsCom` and
items alike), an empty INTEGER or BIT STRING, a 1-octet CODED-ENUM, a TimeStamp not 8 octets long — is
kept there too and written back while it still holds the value; strings are written as given, empty or
longer than IEC 61850-8-1 Table 8 says (flagged with a warning). LDAP, SNMP and SV keep long-form lengths the
same way (Active Directory writes every LDAP message as `30 84 …`), SNMPv3 keeps everything after
`msgVersion` verbatim (`v3Message`), and fields such as the GTP-U spare flag bit or IEC 104 reserved bits
appear, hidden, only when set. A GOOSE or SV
PDU whose BER cannot be walked strictly is kept as `raw` (with an error) instead of being decoded partway.
An `allData` item of a type GOOSE does not decode by field (binary-time, bcd, mMSString, array, …) is kept
as `{dataType: 'Unknown', tag: '<identifier hex>', value: '<content hex>'}`, also inside a Structure, so it
re-encodes as captured and can be edited as hex. Its tag octets are written as given; a tag that is not one
BER identifier (`0102`, `1f`) or a constructed tag whose value is not a series of BER elements is reported
with a warning, since the item would not decode back as given. A DNS (mDNS, LLMNR, NBNS) name keeps its
wire bytes, compression pointer included, in a hidden `raw`, which is written while it still stands for
`value`; an edited name is written from `value`, uncompressed. Content sent encrypted is kept whole instead
of being read as cleartext: a TLS Alert record of other than 2 octets is `encryptedAlert`, a TLS Handshake
record after a ChangeCipherSpec in the same segment (or one whose content does not read as handshake
messages) is `encryptedMessage`, and an IKEv1 message with the Encryption flag carries `encryptedPayloads`.

### The declarative shell vs. the imperative core

`PROTOCOL_SCHEMA` is the schema with its closures stripped (via a `JSON.parse(JSON.stringify())`
round-trip — JSON serialization dropping functions is the deliberate boundary). What remains is pure,
serializable JSON Schema you can ship to a frontend to drive a form; the byte offsets, bit fields and
TLV/BER parsing stay behind in the closures. When you add a field, keep that split: anything a form
needs must be serializable schema, anything procedural belongs in the closures.

### Cross-layer fixups run as post-handlers

Length fields and checksums depend on bytes another layer only finalizes later. Headers register
post-encode/decode handlers with priorities for these fixups; packet-level post-encode handlers run
last-in-first-out (outer layers depend on inner layers' final bytes), post-decode handlers run
first-in-first-out (inner semantics depend on outer context, e.g. TCP's checksum needs the IPv4
addresses).

### Custom and additional headers

`new Codec(customCodecs)` takes an array of header classes. A custom class replaces the built-in with
the same `PROTOCOL_ID`; a class with a new id is appended. To add a brand-new built-in protocol,
implement a `BaseHeader` subclass and register it in `PacketHeaders.ts` (and re-export it from the
package's entry point).

### Editor helpers

Alongside `decode`/`encode`, `Codec` exposes read-only projections over the same decode for building an
editor UI: `dissect(packet)` returns a field tree annotated with each field's exact byte span, label and
error/ok severity (a Wireshark-style hex-to-field view); `summary(decoded)` renders a one-line
description (Wireshark's Info column); `allowedNextLayers`, `childDiscriminator` and `checkConsistency`
describe and validate which layer may follow which.

`allowedNextLayers(parent)` lists each child with the `{field, value}` to set on the parent so decode
routes to it. Children decode recognizes by their own bytes (LLC after an 802.3 frame, COTP after TPKT,
S7comm / ISO-Session / RDP after COTP, MMS after ISO-Session, RTPS, BitTorrent, Ethernet in VXLAN, IPv4 and
IPv6 in a GTP-U G-PDU, a TLS record or an IEC 104 APDU after another in the same TCP segment) are listed
too — a header declares them with `heuristicParents` — usually with a `null` discriminator (nothing to
set), or with the parent value they need (RDP: COTP `pduType` 0xE0; Ethernet in GRE or GENEVE:
`protocolType` 6558; IP in GTP-U: `msgType` 255, the G-PDU). Encode sets that value when the parent leaves
it out and the child is the next input layer. A header that decode recognizes by its parent reads the same
declaration in its `match()`, so the list and decode agree: every pair of adjacent layers the fixtures
decode to is listed. A child keyed more than once (SMB1 and SMB2 on TCP 445
and 139) is listed with the key it declares first. On 139 a NetBIOS Session Message carrying an SMB
header decodes as `smb1` / `smb2`, its 4 octets included as over 445; any other NBSS PDU stays `nbss`. Every listed layer re-opens as that layer when added from scratch:
signature fields default to the protocol constants, and a free-form message defaults to a minimal valid one
(an HTTP request line, a STOMP CONNECT frame, the LLDP mandatory TLVs, an MPLS label entry, the SSH
identification line, an ARP request, a GOOSE message with one dataset entry, an SV message with one
ASDU, …), and an EtherType payload matches under every parent that carries an EtherType (802.1Q, HSR,
SNAP, GRE, GENEVE). Built that way, every listed layer encodes with no warning and decodes with no error.

Headers that run over one IP version only — ICMP over IPv4; ICMPv6, OSPFv3 and the IPv6 Hop-by-Hop header
over IPv6 — are listed only under that version (Hop-by-Hop only directly under `ipv6`). Under a layer that
does not say which version it rides on, such as AH, pass the layers beneath it:
`allowedNextLayers('ah', {ancestors: ['eth', 'ipv4']})` (`childDiscriminator` takes the same option);
without them both versions' children are listed. Sercos III, whose MST CRC covers the MAC addresses of
its own frame, is listed under Ethernet, 802.1Q, HSR and SNAP but not under GRE or GENEVE (it still
decodes there; encode cannot calculate its CRC and says so). Under a tag or SNAP the CRC is calculated
over the frame's destination and source address, the EtherType 88CD and the telegram type and phase
octets, leaving the tag out: the CRC the telegram carries once a switch or RedBox removes the tag. The
Sercos III specification does not describe tagged telegrams, so this is the codec's choice.
`checkConsistency(layers)` accepts decoded layers or encode input and reports each problem with a `kind`:
`'discriminator'` when a parent's demux field does not route to the child that follows (or does not hold the
value a child recognized by content needs: GRE `protocolType` other than 6558 before Ethernet, GTP-U `msgType`
other than 255 before IP), `'carrier'` when a
child sits on an IP version it does not run over (OSPFv3 over IPv4), Hop-by-Hop does not directly follow
the IPv6 header, or Sercos III is not in an Ethernet frame of its own.

## Built-in headers

191 headers are registered by default: 189 protocols, `raw` (the forced catch-all) and `trailer` (bytes past a layer's own length). Pass custom classes to `new Codec(customCodecs)` to override a built-in with the same id or add new ones.

| id               | name                                                |
| ---------------- | --------------------------------------------------- |
| `adsams`         | Beckhoff ADS/AMS                                    |
| `ah`             | IP Authentication Header                            |
| `amqp`           | AMQP 0-9-1                                          |
| `arp`            | Address Resolution Protocol                         |
| `babel`          | Babel Routing Protocol                              |
| `bacnet`         | BACnet/IP                                           |
| `bfd`            | Bidirectional Forwarding Detection                  |
| `bgp`            | Border Gateway Protocol                             |
| `bittorrent`     | BitTorrent Peer Wire Protocol                       |
| `bsap`           | Bristol/Emerson BSAP over IP                        |
| `c37118`         | IEEE C37.118 Synchrophasor                          |
| `capwap`         | Control And Provisioning of Wireless Access Points  |
| `cdp`            | Cisco Discovery Protocol                            |
| `cms`            | CMS (China Substation Communication, DL/T 2811)     |
| `coap`           | Constrained Application Protocol                    |
| `codesys`        | CODESYS V3                                          |
| `collectd`       | collectd Network Protocol                           |
| `cotp`           | COTP                                                |
| `cql`            | Cassandra CQL                                       |
| `dccp`           | Datagram Congestion Control Protocol                |
| `dhcp`           | Dynamic Host Configuration Protocol                 |
| `dhcpfo`         | DHCP Failover                                       |
| `dhcpv6`         | Dynamic Host Configuration Protocol for IPv6        |
| `diameter`       | Diameter                                            |
| `dnp3`           | Distributed Network Protocol 3                      |
| `dns`            | Domain Name System                                  |
| `dtls`           | Datagram Transport Layer Security                   |
| `eapol`          | EAP over LAN                                        |
| `ecat`           | EtherCAT                                            |
| `eigrp`          | Enhanced Interior Gateway Routing Protocol          |
| `elasticsearch`  | Elasticsearch Transport                             |
| `enip`           | EtherNet/IP                                         |
| `esp`            | IP Encapsulating Security Payload                   |
| `eth`            | Ethernet II                                         |
| `fcoe`           | Fibre Channel over Ethernet                         |
| `ffhse`          | FOUNDATION Fieldbus HSE                             |
| `finger`         | Finger                                              |
| `fins`           | OMRON FINS                                          |
| `ftp`            | File Transfer Protocol                              |
| `gelf`           | Graylog Extended Log Format                         |
| `geneve`         | Generic Network Virtualization Encapsulation        |
| `gesrtp`         | GE-SRTP                                             |
| `git`            | Git Smart Protocol                                  |
| `glbp`           | Gateway Load Balancing Protocol                     |
| `goose`          | IEC61850 GOOSE                                      |
| `gopher`         | Internet Gopher Protocol                            |
| `gre`            | Generic Routing Encapsulation                       |
| `gtp`            | GPRS Tunnelling Protocol, User plane                |
| `gtpv2`          | GPRS Tunnelling Protocol version 2, Control plane   |
| `hartip`         | HART-IP                                             |
| `hsr`            | High-availability Seamless Redundancy               |
| `hsrp`           | Hot Standby Router Protocol                         |
| `http`           | Hypertext Transfer Protocol                         |
| `http2`          | Hypertext Transfer Protocol 2                       |
| `iax2`           | Inter-Asterisk eXchange v2                          |
| `icmp`           | Internet Control Message Protocol                   |
| `icmpv6`         | Internet Control Message Protocol v6                |
| `ident`          | Identification Protocol                             |
| `IEC104_I_Frame` | IEC 60870-5-104                                     |
| `IEC104_S_Frame` | IEC 60870-5-104                                     |
| `IEC104_U_Frame` | IEC 60870-5-104                                     |
| `igmp`           | Internet Group Management Protocol                  |
| `imap`           | Internet Message Access Protocol                    |
| `ipfix`          | IP Flow Information Export                          |
| `ipv4`           | Internet Protocol Version 4                         |
| `ipv6`           | Internet Protocol Version 6                         |
| `ipv6-hopopt`    | IPv6 Hop-by-Hop Option                              |
| `irc`            | Internet Relay Chat                                 |
| `isakmp`         | ISAKMP/IKE                                          |
| `iscsi`          | Internet Small Computer Systems Interface           |
| `isis`           | Intermediate System to Intermediate System          |
| `iso-session`    | ISO Session                                         |
| `kafka`          | Kafka                                               |
| `kerberos`       | Kerberos                                            |
| `knxnetip`       | KNXnet/IP                                           |
| `l2tp`           | Layer Two Tunneling Protocol                        |
| `lacp`           | Link Aggregation Control Protocol                   |
| `ldap`           | LDAP                                                |
| `ldp`            | Label Distribution Protocol                         |
| `lisp`           | Locator/ID Separation Protocol                      |
| `llc`            | Logical Link Control                                |
| `lldp`           | Link Layer Discovery Protocol                       |
| `llmnr`          | Link-Local Multicast Name Resolution                |
| `lpd`            | Line Printer Daemon Protocol                        |
| `macsec`         | MAC Security                                        |
| `marker`         | Link Aggregation Marker Protocol                    |
| `mdns`           | Multicast DNS                                       |
| `megaco`         | Media Gateway Control Protocol (H.248/Megaco)       |
| `memcached`      | Memcached                                           |
| `mgcp`           | Media Gateway Control Protocol                      |
| `mms`            | Manufacturing Message Specification                 |
| `modbus`         | Modbus/TCP                                          |
| `modbusudp`      | Modbus/UDP                                          |
| `mongodb`        | MongoDB Wire Protocol                               |
| `mpls`           | Multiprotocol Label Switching                       |
| `mqtt`           | MQTT                                                |
| `mqttsn`         | MQTT for Sensor Networks                            |
| `mysql`          | MySQL Protocol                                      |
| `nats`           | NATS Client Protocol                                |
| `nbds`           | NetBIOS Datagram Service                            |
| `nbns`           | NetBIOS Name Service                                |
| `nbss`           | NetBIOS Session Service                             |
| `netflow5`       | NetFlow v5                                          |
| `nfs`            | Network File System                                 |
| `nhrp`           | NBMA Next Hop Resolution Protocol                   |
| `nntp`           | Network News Transfer Protocol                      |
| `ntp`            | Network Time Protocol                               |
| `olsr`           | Optimized Link State Routing                        |
| `opcua`          | OPC UA Connection Protocol                          |
| `opcua-pubsub`   | OPC UA PubSub                                       |
| `openflow`       | OpenFlow                                            |
| `openvpn`        | OpenVPN Protocol                                    |
| `ospf`           | Open Shortest Path First                            |
| `ospfv3`         | Open Shortest Path First version 3                  |
| `pcworx`         | PCWorx                                              |
| `pgsql`          | PostgreSQL Protocol                                 |
| `pim`            | Protocol Independent Multicast                      |
| `pnio`           | PROFINET Real-Time                                  |
| `pop3`           | Post Office Protocol v3                             |
| `powerlink`      | Ethernet POWERLINK                                  |
| `pppoe-disc`     | PPP-over-Ethernet Discovery                         |
| `pppoe-sess`     | PPP-over-Ethernet Session                           |
| `pptp`           | Point-to-Point Tunnelling Protocol                  |
| `ptp`            | Precision Time Protocol                             |
| `quic`           | QUIC Transport                                      |
| `r-session`      | IEC 61850-90-5 Session                              |
| `radius`         | Remote Authentication Dial-In User Service          |
| `raw`            | Raw Data                                            |
| `rdp`            | Remote Desktop Protocol                             |
| `redis`          | Redis Serialization Protocol                        |
| `rfb`            | RFB (VNC)                                           |
| `rip`            | Routing Information Protocol                        |
| `ripng`          | RIP for IPv6                                        |
| `rlogin`         | Rlogin                                              |
| `rmcp`           | Remote Management Control Protocol                  |
| `rsvp`           | Resource ReSerVation Protocol                       |
| `rsync`          | Rsync Daemon Protocol                               |
| `rtcp`           | RTP Control Protocol                                |
| `rtp`            | Real-time Transport Protocol                        |
| `rtps`           | Real-Time Publish-Subscribe Wire Protocol           |
| `rtsp`           | Real Time Streaming Protocol                        |
| `s7comm`         | S7 Communication                                    |
| `sctp`           | Stream Control Transmission Protocol                |
| `sercos3`        | Sercos III                                          |
| `sflow`          | sFlow v5                                            |
| `sip`            | Session Initiation Protocol                         |
| `skinny`         | Skinny Client Control Protocol                      |
| `slmp`           | SeamLess Message Protocol                           |
| `slp`            | Service Location Protocol                           |
| `slpv1`          | Service Location Protocol Version 1                 |
| `smb1`           | SMB1                                                |
| `smb2`           | SMB2                                                |
| `smpp`           | Short Message Peer-to-Peer                          |
| `smtp`           | Simple Mail Transfer Protocol                       |
| `snap`           | Sub-Network Access Protocol                         |
| `snmp`           | Simple Network Management Protocol                  |
| `socks4`         | SOCKS4                                              |
| `socks5`         | SOCKS5                                              |
| `ssdp`           | Simple Service Discovery Protocol                   |
| `ssh`            | SSH                                                 |
| `statsd`         | StatsD Metrics Protocol                             |
| `stomp`          | Simple Text Oriented Messaging Protocol             |
| `stp`            | Spanning Tree Protocol                              |
| `stun`           | Session Traversal Utilities for NAT                 |
| `sunrpc`         | ONC RPC                                             |
| `sv`             | IEC61850 Sampled Values                             |
| `syslog`         | Syslog                                              |
| `tacacs`         | TACACS+                                             |
| `tcp`            | Transmission Control Protocol                       |
| `telnet`         | Telnet                                              |
| `teredo`         | Teredo IPv6 over UDP tunneling                      |
| `tftp`           | Trivial File Transfer Protocol                      |
| `timeproto`      | Time Protocol                                       |
| `tls-alert`      | Transport Layer Security(Alert Protocol)            |
| `tls-appdata`    | Transport Layer Security(Application Data Protocol) |
| `tls-ccsp`       | Transport Layer Security(ChangeCipherSpec Protocol) |
| `tls-handshake`  | Transport Layer Security(Handshake Protocol)        |
| `tls-heartbeat`  | Transport Layer Security(Heartbeat Protocol)        |
| `tpkt`           | TPKT                                                |
| `trailer`        | Trailer                                             |
| `udp`            | User Datagram Protocol                              |
| `vlan`           | 802.1Q Virtual LAN                                  |
| `vrrp`           | Virtual Router Redundancy Protocol                  |
| `vxlan`          | Virtual eXtensible Local Area Network               |
| `wccp`           | Web Cache Communication Protocol                    |
| `whois`          | WHOIS                                               |
| `wireguard`      | WireGuard                                           |
| `wol`            | Wake-on-LAN                                         |
| `wsdiscovery`    | Web Services Dynamic Discovery                      |
| `xmpp`           | Extensible Messaging and Presence Protocol          |
| `zabbix`         | Zabbix Protocol                                     |

## License

MIT
