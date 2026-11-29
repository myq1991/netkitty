# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.

# [2.13.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.12.0...@netkitty/codec@2.13.0) (2026-11-29)


### Bug Fixes

* **codec:** list WebSocket after TCP when it is opted in, the parent its match() requires ([be90b95](https://github.com/myq1991/netkitty/commit/be90b95618706f01a1cf12cdfd9fcff917406452))


### Features

* **codec:** list the layers decode reads by content after tunnels, TLS records and IEC 104 APDUs ([760d6bc](https://github.com/myq1991/netkitty/commit/760d6bc434c7061a681c740da4f17814418354d7))
* **codec:** name the layer, kind and values of encode problems; report fields left out that cannot come back ([96062fd](https://github.com/myq1991/netkitty/commit/96062fd2bc7fb52422450cbc443c08875de2e8de))


### Performance Improvements

* **codec:** set layerIndex on the encode's own problem entries instead of copying them ([bb711dc](https://github.com/myq1991/netkitty/commit/bb711dce143e36175a66318114b235e1cdf1c8c3))

### Upgrade note

- **Encode problems name their layer.** Every entry of `encode()`'s `errors` has `layerIndex`, the index of
  its layer in the input array (the index a `CodecSchemaValidateError` gives), those recorded after every
  layer is encoded (checksums, lengths) included. Only keys are added; a test that compares an entry to a
  literal with `deepStrictEqual` needs the new key.
- **Problem codes.** Problems of a known kind carry `code`: `NOT_FOUND` (message `'Not Found'`, on encode
  and decode), `GIVEN_DIFFERS`, `REQUIRED_LEFT_OUT`, `NO_OCTETS`, `UNKNOWN_PROTOCOL`, `EXCEPTION` (`'Decode
  error: …'` / `'Encode error: …'`). A `GIVEN_DIFFERS` problem also carries `given`, `calculated` (numbers,
  or strings for hex and text fields; never a bigint) and `tcpContinuation`. Its message is unchanged. A
  Diameter AVP or SCTP chunk padding is compared by size, as before ('Padding 2 octets differs from 1
  octet'), and carries the octets as `given` / `calculated`.
- **Wording changes.** GOOSE `numDatSetEntries` and IEC 104 `numberOfObject` mismatches use the common
  wording: `'NumDatSetEntries 3 differs from 1, the value encode calculates for what is written; written as
  given'` (was `'… differs from the 1 allData item(s) written; written as given'`) and `'Number Of Object 0
  differs from 2, …'` (was `'Number of objects 0 differs from the 2 IOA item(s), all of which are
  written'`); over TCP a count above the items gets the TCP suffix. SV's `'No svID'`, `'No smpCnt'`, … at
  `svPdu.seqASDU[i]` are now `'SvID left out: not written, though the ASDU (IEC 61850-9-2) requires it'` at
  the field (`svPdu.seqASDU[i].svID`).
- **GOOSE `numDatSetEntries` is `autoCalculated`.** Left out, it is the number of `allData` items written;
  it used to be left out of the goosePdu with only an info. A captured goosePdu without it keeps it out on
  re-encode (hidden `goosePdu.encoding.numDatSetEntries.absent`). The goosePdu fields IEC 61850-8-1
  requires (`gocbRef`, `timeAllowedtoLive`, `datSet`, `t`, `stNum`, `sqNum`, `confRev`, `allData`) are
  still not written when left out, now with a `REQUIRED_LEFT_OUT` warning instead of an info. Decode no
  longer reports a goosePdu without `goID` (OPTIONAL), `simulation` or `ndsCom` (DEFAULT FALSE), as tshark
  does not, and does report one without `allData`.
- **More fields left out are reported** where the frame would not decode back: a layer that writes no
  octets (`NO_OCTETS`: an MPLS layer with no label entry, a collectd message with no part), a savPdu of no
  ASDU, an SNMP PDU Body under an RFC 3416 PDU type, a PostgreSQL startup message whose body does not start
  with protocol version 3 or a request code, an ISO Session SPDU Identifier that is no SPDU type. SOCKS4
  `version` is `autoCalculated` (its schema default 4 is gone): left out it is 4 for a request and 0 for a
  reply (a reply used to get 4 and decode as a request), and a given one that does not match is reported.
- **`allowedNextLayers()` lists 39 more pairs**, the layers decode reads by content: Ethernet after VXLAN,
  and after GRE and GENEVE with `protocolType` 6558; IPv4 and IPv6 after a GTP-U G-PDU (`msgType` 255); any
  TLS record after another; any IEC 104 I, S or U frame after another. Encode sets such a parent value when
  it is left out (`gtp.msgType` is now `autoCalculated`), and `checkConsistency()` reports another one
  (`kind: 'discriminator'`). `HeuristicParent` has an optional `required`; `BaseHeader` has
  `followsHeuristicParent()` for a `match()` that recognizes its header by the parent.
- **DNS**: a compression pointer back to a name whose labels run past the pointer (a corrupted capture) is
  written as captured; it used to be rewritten from the value.





# [2.12.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.11.0...@netkitty/codec@2.12.0) (2026-11-29)


### Bug Fixes

* **codec:** accept a TPKT Length that ends where the next PDU starts ([b9c4e5f](https://github.com/myq1991/netkitty/commit/b9c4e5ff8b78dd0f0fc1d4c29714ca9e9517128c))
* **codec:** calculate ICMP, ICMPv6 and GRE checksums over the payload layers ([484d089](https://github.com/myq1991/netkitty/commit/484d089f693b262366044fbbdda866546a57ff95))
* **codec:** calculate length and count fields that were written as 0 when left out ([d1ae5b8](https://github.com/myq1991/netkitty/commit/d1ae5b83e0eb194e3f2195aa8faf025ff1c210b9))
* **codec:** calculate the Sercos III MST CRC under 802.1Q, HSR and SNAP ([b456bde](https://github.com/myq1991/netkitty/commit/b456bde7f819ce2f8c543793baa6943dd4c5b864))
* **codec:** check GOOSE, Sampled Values and IEC 104 lengths and items against the bytes ([eafb2b2](https://github.com/myq1991/netkitty/commit/eafb2b28c0d624217240edfae2d9e7318efb0338))
* **codec:** keep a ClientHello after a compatibility ChangeCipherSpec in the clear ([dc91072](https://github.com/myq1991/netkitty/commit/dc91072cb5f472369ae4b0d2d42acd28e8e770cf))
* **codec:** keep encrypted TLS alerts, handshake messages and IKEv1 payloads whole ([f586e13](https://github.com/myq1991/netkitty/commit/f586e13cb3152f30166134df130b9fe9826a6e3f))
* **codec:** pad a calculated iSCSI AHS and check Memcached key and extras lengths ([e5eff4d](https://github.com/myq1991/netkitty/commit/e5eff4dfa2685c14e7fbc5261c710893b3c279db))
* **codec:** report given lengths in array items the same way, and skip IPv4 fragments ([0f35775](https://github.com/myq1991/netkitty/commit/0f357750af767e65b7bfff0288a33c192386165a))
* **codec:** say when a length over TCP may be a PDU continued in the next segment ([6126d7b](https://github.com/myq1991/netkitty/commit/6126d7b6c250721a6a9cbacec05667fb94009dfd))
* **codec:** stop FF-HSE claiming other TCP payloads and derive R-GOOSE header lengths last ([75d3275](https://github.com/myq1991/netkitty/commit/75d3275dea3b4dca9ec34fef83ef5f6b8cf102bd))
* **codec:** warn when a given length or checksum differs from what is written ([c91766f](https://github.com/myq1991/netkitty/commit/c91766f9040f5bfb10ac555e1a09d6e495b9f6f3))
* **codec:** warn when a given length or checksum differs from what is written (group A) ([1bcf488](https://github.com/myq1991/netkitty/commit/1bcf48824fc158387fdb4c94583f9e04112b53f2))
* **codec:** warn when a given length or checksum differs from what is written (group B) ([4857c33](https://github.com/myq1991/netkitty/commit/4857c338b35d638c18e38b1f9252acc8b7ddcb39))
* **codec:** warn when a given length or checksum differs from what is written (group C) ([81db510](https://github.com/myq1991/netkitty/commit/81db51089ef2922e360e995422d67ad81e8b904a))
* **codec:** warn when a given length or checksum differs from what is written (group D) ([301dd35](https://github.com/myq1991/netkitty/commit/301dd35a36913269bc67b9b6fd8d3d0be9c8d457))
* **codec:** write a DNS name from its value once its raw form no longer holds it ([e2fd5d6](https://github.com/myq1991/netkitty/commit/e2fd5d6c8ee198ea968041e56fb61c43ed44339a))
* **codec:** write empty encrypted TLS and IKEv1 content as empty ([5c13289](https://github.com/myq1991/netkitty/commit/5c13289e5dc055a71e67e0f7beadfe8274f465a7))


### Performance Improvements

* **codec:** run synchronous post handlers without awaiting, and take pseudo-header addresses from the IP header ([2410678](https://github.com/myq1991/netkitty/commit/241067898e3728d4510b20f085480dd2a779d23b))

### Upgrade note

- **A given length, count or checksum that differs from what is written is reported.** It is still
  written as given (inconsistent frames can still be crafted), and encode adds a `warning` at its path:
  `'Total Length 21 differs from 32, the value encode calculates for what is written; written as given'`.
  Over TCP, a length larger than the frame carries adds `(over TCP, the rest may follow in the next
  segment)`. Every `autoCalculated` field of every header is covered, array items included. Not reported:
  - values a protocol allows besides the calculated one (UDP checksum 0 over IPv4, RSVP checksum 0, SCTP
    zero checksum outside INIT / COOKIE ECHO / ASCONF, a PIM Register checksum over the whole message,
    an ISO Session extended length, DCCP padding options, RTPS octetsToNextHeader 0 on the last
    submessage, fewer RTCP report blocks than present);
  - anything in a layer an IPv4 fragment carries;
  - a TPKT Length that ends where the next PDU in the segment starts;
  - demux fields (`etherType`, `protocol`, `nxt`, `protocolType`): `checkConsistency()` covers them.
  Re-encoding the 2.68 million local frames unchanged gives this warning on 0.3% of them: checksums of
  frames captured on the sending host (checksum offload), TLS records, TPKT and CMS PDUs continued in the
  next TCP segment, and the GOOSE / SV frames whose Length is past the frame end. The bytes are unchanged.
  Encode of input that gives its checksums now calculates them to compare: about 14% more encode time on
  decoded frames.
- **Fields that were written as 0 when left out are now calculated** (`autoCalculated`): DNS section
  counts, SV `noASDU`, HSR `lsduSize` (from the tag to the end of the frame, padding included), MACsec
  `shortLength`, IS-IS `lengthIndicator`, RMCP ASF `dataLength`, SOCKS5 `nMethods`, BitTorrent `pstrlen`,
  ARP hardware and protocol size, VRRP `count`, IGMPv3 `numGroupRecords`, iSCSI `totalAHSLength` (the
  AHS is then padded to whole words), RTCP `reportCount`, KNXnet/IP `headerLength`, GRE `checksum`.
  The schema `default` of HSR `lsduSize`, SOCKS5 `nMethods`, KNXnet/IP `headerLength` and BitTorrent
  `pstrlen` is gone (left out, encode calculates them). Also calculated correctly now: ICMP and ICMPv6
  checksums over data given as a layer after them, R-GOOSE `li` / `headerLength` with an init vector.
- **Decode changes on captured traffic.** Of the 2.68 million local frames, 1,655 decode
  differently:
  - encrypted TLS content is kept whole instead of being read as cleartext: `encryptedAlert` (an Alert
    record of other than 2 octets) and `encryptedMessage` (a Handshake record after a ChangeCipherSpec in
    the segment, or one whose content does not read as handshake messages), and IKEv1 with the Encryption
    flag carries `encryptedPayloads`;
  - a GOOSE or SV Length past the frame end, and an IEC 104 APDU length past the bytes after it, record an
    error;
  - FF-HSE no longer claims TCP payloads with a Message Length above 65535 on ports 1089-1091 (MMS client
    traffic from port 1089 decoded as FF-HSE);
  - an RTPS PAD or INFO_TS with octetsToNextHeader 0 is empty instead of swallowing the next submessage.
- **Kept forms.** A DNS name's `raw` is written only while it still stands for `value`; an edited name is
  written from `value`. A GOOSE Unknown item's tag is written with its octets as given (a leading 00 was
  dropped), with a warning when it is not one BER identifier or a constructed tag holds non-BER content.
- **Sercos III.** The MST CRC is calculated under 802.1Q, HSR and LLC/SNAP over the frame's destination
  and source address, the EtherType 88CD and the telegram type and phase octets, the tag left out (the
  specification does not describe tagged telegrams; this is the codec's choice). `allowedNextLayers()`
  no longer offers Sercos III under GRE or GENEVE (no Ethernet header of its own there; it still decodes,
  and encode reports that the CRC cannot be calculated), and `checkConsistency()` reports it there.
- **Layers built from `{}`** encode with no warning and decode with no error: ARP is an Ethernet/IPv4
  request (was all zeros), GOOSE a complete message with one dataset entry, SV one ASDU with the 9-2 LE
  sample set.





# [2.11.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.10.0...@netkitty/codec@2.11.0) (2026-11-28)


### Bug Fixes

* **codec:** build every layer the editor offers as a well-formed message ([8095af0](https://github.com/myq1991/netkitty/commit/8095af07f01e064255c3a0f732de7faff153a900))
* **codec:** decode SMB carried by NetBIOS on TCP 139 as SMB ([fc43a92](https://github.com/myq1991/netkitty/commit/fc43a922bb5f3319eca31be033c35b78ae8379e3))
* **codec:** keep the BER forms LDAP, SNMP and GOOSE captures use ([408baa7](https://github.com/myq1991/netkitty/commit/408baa74e02900959e2439c4d7511d20dd9f98ed))
* **codec:** keep the long-form lengths of a Sampled Values savPdu ([b5d289e](https://github.com/myq1991/netkitty/commit/b5d289eb03ae2b6c7f200394083d47989c82296a))
* **codec:** leave a layer whose fields cannot re-encode its bytes to raw ([71f8a27](https://github.com/myq1991/netkitty/commit/71f8a277b07bf0eda9b19f3056f043eaab767e40))
* **codec:** name the real cause on a raw layer that replaced a header ([e9a9667](https://github.com/myq1991/netkitty/commit/e9a96674c8d2dd09436a0caf09adbb306d8d0403))
* **codec:** record SNMP and MQTT lengths encode cannot write back ([16761f2](https://github.com/myq1991/netkitty/commit/16761f27eeea3ed1aa328baa7548b20837ccfdd6))
* **codec:** record what a header cannot hold instead of rewriting it ([a6c79bf](https://github.com/myq1991/netkitty/commit/a6c79bf1777e1a4ec701e728574066960683c43a))

### Upgrade note

- **Decode → encode is byte-exact for every packet, malformed or not.** When a layer's fields cannot
  reproduce its bytes (a header cut short, a length its fields would recompute, a form they do not model),
  decode keeps everything from that layer on as `raw`. That `raw` layer carries one error at path `data`
  naming the header it replaced and why, for example
  `'GENEVE could not hold these bytes, kept as raw: optLen: Option region of 252 octets runs past the 84 present'`.
  Over 68,450 malformed variants of the fixtures, no layer that 2.10.0 re-encoded byte for byte becomes
  raw; the ones that do were re-encoded differently from the capture before. Decode of a frame that
  recorded an error encodes it once to check; the first such check of a protocol in a `Codec` compiles
  its validator, which is a one-time cost. Steady-state decode speed is unchanged.
- **Decode changes on valid traffic.** Of the 2.68 million frames in the local captures, 24 decode
  differently: a NetBIOS Session Message on TCP 139 carrying SMB is now `smb1` / `smb2` (its 4 octets
  included, as over 445) instead of `nbss`. Also:
  - SNMPv3 decodes as `snmp` (`version` 3, the rest verbatim in `v3Message`) instead of `raw`;
  - TLS server names and ALPN protocols keep octets above 0x7f (latin1);
  - LDAP, SNMP and Sampled Values long-form lengths, GOOSE TRUE sent as FF, empty items and empty
    `allData`, and the GTP-U spare flag bit now re-encode as captured.
- **New hidden fields, present only when needed:**
  - `encoding` on LDAP, SNMP (and each variable binding) and Sampled Values (`svPdu` and each ASDU),
    holding length-octet counts;
  - `encoding.content` on GOOSE `simulation`, `ndsCom` and `allData` items;
  - `flags.reserved` on GTP-U.
- **GOOSE encodes what it is given.** Strings are no longer cut at 20 octets / 35 characters (a
  warning flags them); empty OCTET/VISIBLE STRING items are written instead of dropped; `allData: []`
  writes `ab 00` instead of omitting allData.
- **Encode changes only for input that leaves fields out:**
  - IPv4 TTL and IPv6 Hop Limit default to 64 (were 0), the TCP window to 65535 (was 0);
  - a Next Header with nothing after it (IPv6, Hop-by-Hop, AH) is 59, No Next Header (was 0);
  - an EtherType with nothing after it under 802.1Q, HSR, GRE or GENEVE is 88B5, IEEE 802 Local
    Experimental (was 0000, which reads as an 802.3 length). Ethernet keeps 0000;
  - a layer built from `{}` changes bytes where the old default was not a message tshark accepts:
    - DCCP is a 20-octet Request with X=1 (was 12 octets);
    - TLS application data is a 28-octet AES-GCM record (was empty);
    - an IEC 104 I-frame is a general interrogation, APDU length 14 (was 10);
    - an IGMP Membership Query waits 100 (10 s);
    - a COTP CR/CC gets its fixed part;
    - protocol versions and signatures are filled for the industrial and messaging headers (ESP,
      PTP, LACP, ISIS, RSVP, Kafka, OPC UA, OpenFlow, CQL, …).
  Every layer the layer graph offers, built from defaults, now dissects in tshark with no malformed
  packet and no error-level expert info. MPLS and VXLAN are the exception: they need a payload.





# [2.10.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.9.0...@netkitty/codec@2.10.0) (2026-11-28)


### Bug Fixes

* **codec:** apply a form's default message only to that form ([e205d1d](https://github.com/myq1991/netkitty/commit/e205d1d187348e56b5aa396d02f58ad23aaf082f))
* **codec:** build every layer the editor offers from defaults that re-decode ([a63e45f](https://github.com/myq1991/netkitty/commit/a63e45f4435c681118e7947b2d28ed31754e30d1))
* **codec:** match EtherType payloads under every parent that carries one ([4286457](https://github.com/myq1991/netkitty/commit/42864579478ca45b31241a26a08bf712123a80b1))
* **codec:** reject IPv6 Hop-by-Hop options beyond a 2048-octet header ([9c2e4fc](https://github.com/myq1991/netkitty/commit/9c2e4fc71020df09866a284b9128f72d9bd9fe44))


### Upgrade note

- **Decode changes where a header selected by an EtherType sits under a parent other than Ethernet:**
  802.1Q, HSR, SNAP, GRE or GENEVE. Such frames used to end in `raw`; they now decode as the header they
  carry, for example PROFINET or EtherCAT behind a VLAN tag, or ARP and GOOSE inside GRE.
  None of the fixtures or the local captures (2.68 million frames) has such a frame, and they all decode
  exactly as before.
- **Encode changes only for input that leaves fields out.** Decode → encode is unchanged.
  - A layer built from defaults is now a minimal valid message.
  - Input that names a message form keeps that form. For example, a PostgreSQL Sync, a LISP
    Map-Register type, an SSH binary packet or a SOCKS5 message with `data` encode exactly as before.
  - Input that gives only part of a message now gets the rest from its default:
    - Teredo with only an indication header gets a bubble as its IPv6 payload;
    - DHCP failover with only a `type` gets the rest of its header (payload offset, time, transaction
      id), and with only a `payload` gets `type` 11 (CONTACT);
    - collectd with only a `trailer` gets a Host part;
    - GELF with `form: 'uncompressed'` and no `message` gets a message;
    - LISP with `type` 1 and no `message` gets a Map-Request.
  - Several messages that used to default to `''` now default to a message: Telnet, Memcached, STOMP,
    Finger, WHOIS, Ident, Gopher and rlogin. SOCKS5 `nMethods` and `methods` now default to 1 and
    `00`.
- **IPv6 Hop-by-Hop options that do not fit a 2048-octet header now fail validation.**

### Behaviour changes (check before upgrading)

#### EtherType payloads match under every parent that carries an EtherType
- **Before,** most headers selected by an EtherType matched only directly on Ethernet (an explicit
  `eth` parent check) or read the parent's `etherType` field, which GRE and GENEVE name `protocolType`.
  Under any other parent they fell to `raw`, although decode had dispatched to them and the editor's
  layer graph offers them there.
- **Affected headers:** PROFINET RT, EtherCAT, EAPOL, LACP, Marker, LLDP, MACsec, FCoE, Sercos III,
  Wake-on-LAN, MPLS, PTP, POWERLINK, PPPoE, HSR, 802.1Q, ARP, GOOSE, Sampled Values, IPv4 and IPv6.
- **Now** `BaseHeader.prevEtherType()` reads the field the parent declares for the `ethertype` demux
  namespace. That is the declaration decode dispatches by, and every one of these headers matches with
  it. IPv4's special case for GRE/GENEVE is folded in.

#### Every layer the editor offers re-decodes when built from defaults
- **Before,** 116 of the 363 parent → child edges that `allowedNextLayers` offers did not come back as
  the same layer when the child was built from defaults alone. 63 of them were the EtherType cases above.
  (One more, AH → OSPFv3, failed only because it was listed without the stack above: OSPFv3 runs over
  IPv6.)
- **LLDP** now defaults to the mandatory IEEE 802.1AB TLVs: Chassis ID, Port ID, TTL 120 and End.
  **MPLS** now defaults to one bottom-of-stack entry (label 16, TTL 64). Both used to write no bytes.
  An MPLS stack with nothing after it is still incomplete; tshark reads it as malformed until a payload
  layer follows.
- **39 application headers** whose verbatim message or payload was empty now default to a minimal
  valid message that their decoder recognizes. tshark 4.6.9 reads every one with no malformed-packet or
  error-level expert info (GELF, StatsD and BSAP-IP, which it does not dissect on those ports, as data):
  - HTTP `GET / HTTP/1.1` with a Host header; RTSP and SIP `OPTIONS` (SIP with the headers RFC 3261
    requires); SSDP `M-SEARCH`.
  - FTP `USER anonymous`, SMTP `EHLO localhost`, POP3 `CAPA`, IMAP `a001 CAPABILITY`, NNTP
    `CAPABILITIES`, IRC `NICK`.
  - Redis `PING`, NATS `PING`, Memcached `version`, STOMP 1.2 `CONNECT`, XMPP stream header.
  - Telnet `IAC DO SUPPRESS-GO-AHEAD`; RFB `RFB 003.008`; rsync `@RSYNCD: 31.0`; a Git
    `git-upload-pack` pkt-line.
  - Finger, Gopher, WHOIS, Ident, LPD and rlogin queries.
  - StatsD counter, GELF 1.1 message, collectd Host part, MGCP `AUEP`, Megaco `AuditValue`,
    WS-Discovery `Probe`.
  - Teredo bubble, a LISP Map-Request, a DHCP failover `CONTACT`, a PostgreSQL 3.0 startup message,
    the SSH identification line, the SOCKS5 no-authentication greeting.
  - Syslog: `<13>1 - localhost netkitty - - - netkitty`, written when both `pri` and `message` are left
    out. It is not a schema default, because a datagram decoded without a PRI has no `pri`.
  - SSH and SOCKS5: the identification line and the greeting, when the form (`isIdentification`,
    `messageType`) is left out and no field of the other form (`data`, `packetLength`) is given.
  - PostgreSQL: the startup body, for a startup message only. LISP: the Map-Request bytes, when
    `type` is 1 or left out.
  - BSAP-IP: one zero octet, since its layout is not public.
- **`allowedNextLayers` now hints a child keyed several times in a namespace with the key the child
  lists first.**
  - SMB1 is now offered on TCP 445 instead of 139, where NBSS claims the bytes first.
  - RTCP is now offered on UDP 5005 instead of 5007.
  - No other hint changed.
- **`allowedNextLayers` used with the stack above (`ancestors`), as an editor uses it:** every edge now
  decodes back as the same layer, and the default-built packet re-encodes byte for byte.

#### Rules a schema cannot state
- **`BaseHeader.inputIssues()` is new.** A header can use it to state a rule that its schema cannot
  express, such as a total over items. `validate()` runs it after the schema passes and reports a
  failure as a `CodecSchemaValidateError` at the field's path. `keyword` and `params` name the rule in
  place of Ajv's.
- **IPv6 Hop-by-Hop uses it.** Its 8-bit Hdr Ext Len counts 8-octet units less one, so the header is at
  most 2048 octets.
  - Options that make it longer now fail at `items`, with keyword `maxHeaderLength` and the message
    `must fit a header of at most 2048 octets (these options make N)`.
  - Before, the length wrapped and the bytes were wrong; the error `Options too large…` was recorded
    and is no longer produced.





# [2.9.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.8.0...@netkitty/codec@2.9.0) (2026-11-28)


### Bug Fixes

* **codec:** keep IEC 104 reserved bits through decode and encode ([e127e0d](https://github.com/myq1991/netkitty/commit/e127e0db6174c9bc7ee8880e64162ecc1682eb0c))
* **codec:** tighten TCP option checks and name a discriminator's values ([e186d4b](https://github.com/myq1991/netkitty/commit/e186d4bf9711af95302b6d690f1cde235c223b8f))


### Upgrade note

- **Decoding is unchanged for traffic whose IEC 104 reserved bits are 0.** That covers the fixtures
  and the local captures. A frame that sets reserved bits now decodes with extra hidden fields and
  re-encodes as captured.
- **One input that used to pass now fails:** a named TCP option that also carries `kind`.
- **Two messages change:**
  - when a variant discriminator does not match, the message lists the accepted values;
  - a Window Scale shift above 14 now records a warning on encode.

### Behaviour changes (check before upgrading)

#### IEC 104 reserved bits are kept
- **Before,** decode dropped the reserved bits of the information elements and encode wrote them as 0,
  so a frame that set one did not re-encode as captured.
- **Now,** decode keeps a group of reserved bits that is not 0 as a hidden field of the object, and
  encode writes it back. The fields are:
  - `RES`: the RES bits of SIQ, DIQ, QDS, SEP, SCO, SPE and OCI;
  - `QDP_RES`: those of QDP;
  - `RES2`, `RES3`, `RES4`: those of each CP56Time2a. For F_SC_NB_1 they sit inside `RangeStartTime`
    and `RangeStopTime`. RES1 was already kept, as `GEN`.
- **In the schema,** the IOA variants declare these fields hidden and not required. The range of each
  is its bit width.
- **Left out,** a field is 0. Objects whose reserved bits are 0 decode exactly as before, without
  these fields.
- **Coverage:** every bit of every element of all 55 types now survives decode → encode. 16,500 random
  objects re-encode byte for byte; in 2.8.0, 3,044 of them did not.

#### TCP options
- **A named option that also carries `kind`** (`{option: 'SACK', kind: 5}`) now fails validation at
  `tcp.options[i].kind` with `must not be present`.
  - Before, it was encoded as the named option and `kind` was ignored.
  - The rule mirrors the generic `{kind, data}` variant, which already refuses `option`.
  - Each named variant declares this as a hidden `kind: {not: {}}`.
- **A Window Scale shift of 15–255** is still written as given, but encode now records the warning
  `Window Scale option TLV value should between 0 and 14` at `options[i]`. RFC 7323 caps the shift at
  14, and decode already records the same message as an error.

#### Validation messages
- **A discriminator that matches no variant now gets a message listing the values the variants
  accept.** Before, the message was Ajv's `must be equal to constant`. Examples:
  - a TCP `option`: `must be one of 'EOL', 'NOP', 'MSS', 'Window-Scale', 'SACK-Permitted', 'SACK', 'TS',
    'UTO', 'TCP-AO'`;
  - a GOOSE `dataType`;
  - a Hop-by-Hop `type`, which also accepts an integer: `must be one of 'Pad1', … or integer`.
- **A property that a variant does not allow** now reads `must not be present`.
- **The rest of the error is unchanged:** `errors` still carries Ajv's own error objects, and `path`
  and the reported field are the same as before.





# [2.8.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.7.0...@netkitty/codec@2.8.0) (2026-11-28)


### Bug Fixes

* **codec:** decode IEC 104 VTI as a signed value ([7efed8c](https://github.com/myq1991/netkitty/commit/7efed8c3812597fe9382b8a78cc0ceabb50216e0))
* **codec:** validate IEC 104 information objects by messageTypeId ([9b19271](https://github.com/myq1991/netkitty/commit/9b192716f049b31fa2bd1311693ad27c7e6fb7f4))
* **codec:** write Hop-by-Hop options with a one-octet length ([26650e1](https://github.com/myq1991/netkitty/commit/26650e14e3b340048f7bf3e8fbb40e3bd70f8d3c))


### Upgrade note

- **Encode now validates each IEC 104 information object against the variant of its frame's
  `messageTypeId`.** Every object decode produces passes:
  - the fixtures;
  - the local capture;
  - random object octets of all 55 types.
- **One decoded value changes.** VTI (M_ST_NA_1, M_ST_TB_1) is signed, as the standard and Wireshark
  have it: `0x40`–`0x7f` now decode as −64…−1 instead of 64…127. A template saved with a VTI of 64–127
  now fails validation (`must be <= 63`). Give the signed value (value − 128), or import it again.
- **Hop-by-Hop options with a value of 128 octets or more are now written correctly.**

### Behaviour changes (check before upgrading)

#### IEC 104 information objects are validated by `messageTypeId`
- **How it works:** the `IEC104_I_Frame` schema has a root `allOf` with one standard (draft-07)
  `if`/`then` per type. When `messageTypeId` is N, every `IOA` item must match N's variant (a `$ref` to
  `IOA.items.anyOf[i]`).
  - A consumer that compiles the published schema with its own Ajv (draft-07, Ajv 6 included) gets the
    check without registering anything.
  - The `if` declares `type: 'integer'`, so a `messageTypeId` given as a string is converted before it
    is compared.
- **Before:** the objects carry no discriminator, so an object that failed its own type's variant was
  accepted by any other variant it fitted. Encode then wrote it wrong, with no error. About 240 fields of
  23 types were affected, for example:
  - M_ST_TB_1: VTI 500 was written as 116, T 3 as 1, OV 2 as 0, Minutes 99 as 35;
  - M_BO_NA_1: BSI 2^33 was written as 0.

  These now fail validation at `IOA[i].<field>`.
- **An object shaped for another type** (a double-point object in a single-point frame, say) now fails
  on the field it lacks (`must have required property 'SPI'`). Before, encode wrote that field as 0, with
  no error.
- **A `messageTypeId` with no variant** is still checked against the `anyOf` only.
- **The check needs the whole frame.** Validating the `IOA` array on its own, against
  `IOA.items`, still accepts an object through any variant it fits, as before.

#### IEC 104 ranges match the bits
- DCS (C_DC_NA_1, C_DC_TA_1), RCS (C_RC_NA_1, C_RC_TA_1) and ES (M_EP_TD_1) are two bits. Their
  maximum is now 3 instead of 4; a 4 used to be written as 0.
- GS (M_EP_TE_1) and GC (M_EP_TF_1) are one bit. Their maximum is now 1 instead of 4; 2 to 4 used to be
  written as 0 or 1.
- QL (C_SE_NA_1/NB_1/NC_1, C_SE_TA_1/TB_1/TC_1) is seven bits. Its maximum is now 127 instead of 63.
  Decode produced 64–127. For C_SE_NB_1 and C_SE_NC_1 that failed to re-encode; the other four types
  were accepted only through the gap closed above.

#### IEC 104 VTI decodes signed
- VTI is a 7-bit two's complement value from −64 to 63 (IEC 60870-5-101 7.2.6.5). That is what the
  schema always declared and what Wireshark shows: `0x7f` is −1.
- Before, decode read it unsigned (`0x7f` as 127), a value its own schema did not allow. Encode
  already wrote −64…−1 as `0x40`…`0x7f`, and still does.

#### IEC 104 labels
- These variant labels were copies of another variant's and are now their own:
  - M_ME_NB_1: Scaled Value;
  - M_DP_TB_1, M_ST_TB_1, M_BO_TB_1, M_ME_TD_1, M_ME_TE_1, M_ME_TF_1 and M_IT_TB_1: they were all
    labelled "Single-point Information With CP56Time2a Time Tag";
  - C_BO_NA_1 and C_BO_TA_1: now labelled as commands.
- GC's label is now "General Command To Output Circuit"; it read "General Start".
- All 55 variant labels are distinct.

#### Hop-by-Hop options
- **Each option is now written as type, one length octet, then the value** (RFC 8200 §4.2).
  - Before, a BER TLV writer gave a value of 128 octets or more a multi-octet length, with no error:
    PadN n 128 was written as `01 81 80 …`.
  - A long option decoded from a packet therefore did not re-encode.
- **Value limits.** A value can now be at most 255 octets:
  - PadN `n` is 0–255;
  - MPL `value`, DFF `message`, SMF_DPD `hash` and Custom `data` are at most 510 hex digits.
- **SMF_DPD `hash` is declared hex.** Decode emits it as hex and encode reads it as hex, but it was
  declared utf8, so a value that was not hex was written wrong with no error.
- **Oversized headers are reported.** Options that make the header longer than 2048 octets now record
  `Options too large…`. The 8-bit Hdr Ext Len still wraps.





# [2.7.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.6.0...@netkitty/codec@2.7.0) (2026-11-28)


### Bug Fixes

* **codec:** validate an item only against the variant it names ([99fe79d](https://github.com/myq1991/netkitty/commit/99fe79d20541d2e618d84e1c7401ddd78c02639a))
* **codec:** walk TCP options by their length octet ([1c828d4](https://github.com/myq1991/netkitty/commit/1c828d4f4346dbe8b285ae29c86fc5442e9cad64))


### Upgrade note

Two changes, both in item arrays:

- Encode now rejects TCP option, GOOSE `allData` and Hop-by-Hop option items that it used to accept
  through another variant and then wrote wrong. Every item decode produces passes.
- TCP decode now walks each option by its own length octet. This changes the decoded `options` only
  for options of a kind with no named item (MPTCP, TCP Fast Open…) and for options whose length does not
  fit, and such segments now re-encode byte for byte.

The existing fixtures and the local captures decode and re-encode exactly as before.

A template saved from an earlier decode of a segment with such options (MPTCP, TCP Fast Open…) holds the
wrong `data` and an extra option that is not in the packet. It still encodes to the same wrong bytes, so
import it again from the capture.

### Behaviour changes (check before upgrading)

#### Items are validated against the variant they name
- **TCP `options`:** each named variant now requires `option`. The generic `{kind, data}` variant requires
  `kind` and must not carry `option`.
  - Before, a named item that failed its own variant was accepted by the generic one (which declares
    neither `option` nor the item's fields), and a `{kind, data}` item that failed was accepted by a named
    one. Encode then wrote them wrong, with no error:
    - `{option: 'MSS', mss: 70000}` was written as MSS 4464;
    - `{option: 'Window-Scale', shift: 300}` as shift 44;
    - `{option: 'TS', tsval: -1}` as TSval 4294967295;
    - `{kind: 99, data: 'zzzz'}` as `63 02`.
  - `{option: 'SACK', blocks: ['zz']}` was dropped from the options with an encode error.
  - All of these now fail validation at the field, for example `tcp.options[1].mss` (`must be <= 65535`),
    `tcp.options[1].blocks[0]` and `tcp.options[1].data` (`must match format "hex"`).
- **TCP items with neither `option` nor `kind`** (`{}`, `{mss: 1460}`) were written as an EOL (one zero
  octet). They now fail with `must have required property 'option'` at `tcp.options[i].option`.
  - A misspelt `option` (`'Mss'`) was also written as an EOL. It now fails at `tcp.options[i].option`.
  - `{kind: N}` and `{kind: N, data}` are unchanged.
- **TCP ranges:**
  - `kind` is now 0–255, the width of its octet; 300 used to be written as 44.
  - Window Scale `shift` is now 0–255, the width of its octet, instead of 0–14. Decode keeps a shift
    above 14 and records an error, and such a value must still re-encode now that the range is enforced.
    The schema therefore no longer shows the RFC 7323 limit of 14, and encode writes 15–255 with no
    warning, as it did before.
- **GOOSE `allData` items** (and the items nested in a Structure) now require `dataType`. Without it, an
  item was accepted by whichever variant its value fitted and encoded with the warning `Invalid dataType,
  ignored`. It now fails validation at `goosePdu.allData[i].dataType`.
- **Hop-by-Hop option items** now require `type`, and a Custom item's numeric `type` is 0–255. An item
  without `type` used to be left out of the bytes, with padding filling its place, and a Custom item with
  type 300 was dropped. Both now fail validation.
- **IEC 104 information objects are not covered yet.** Their variant comes from the frame's
  `messageTypeId`, so an object that fails its own type's variant can still be accepted by another one.
  This is recorded as a known gap.

#### TCP options are walked by their length octet
- **Options of a kind with no named item** (MPTCP 30, TCP Fast Open 34, experimental 253/254, any other)
  now decode as `{kind, data}`, with `data` the length − 2 value octets, the way encode writes them.
  - Before, `data` started at the length octet and stopped one octet short. That last octet was then read
    as the next option's kind, which added an option that is not in the packet and usually an error.
  - For example, `1e 0c 00 81 …` (MPTCP MP_CAPABLE) decoded as `{kind: 30, data: '0c0081…'}` followed by
    a Timestamp, and re-encoded as `1e 0c 0c 00 81 …`.
- **A named kind whose length octet is not its own size** now decodes as `{kind, data}` with an error,
  which is what Hop-by-Hop options already do. It covers:
  - MSS ≠ 4, Window Scale ≠ 3, SACK-Permitted ≠ 2, Timestamp ≠ 10 and UTO ≠ 4. These keep the error
    message they already had (`MSS option TLV length should be 4`…).
  - SACK that is not 2 plus 8 per block. This had no error before and now records `SACK option TLV
    length should be 2 plus 8 per block`.

  Before, the named item was read at its own size, so the walk lost its place.
- **An option that cannot be walked** (no length octet, a length below 2, or a length that runs past the
  end of the header) now ends the walk.
  - It and the rest of the options area are kept verbatim in the new `tcp.optionsTrailing` (hex), with an
    error at that path, and encode writes them after the options.
  - Before, re-encode wrote such an option with length 2. An option that ran past the header also took
    payload octets into its `data` and into the header.
  - The error is now `Option kind <n> has no length octet` / `has TLV length <n>, less than 2` / `has TLV
    length <n>, past the end of the options area (<m> octets left)`, followed by `: the remaining <m>
    octets kept as trailing octets`, at `optionsTrailing`. It replaces these errors, which were recorded at
    `options[i]` and are no longer produced:
    - `Option TLV length should not less than 2`
    - `SACK option block count should not less than 0`
    - `TCP Authentication Option TLV length should not less than 2`





# [2.6.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.5.0...@netkitty/codec@2.6.0) (2026-11-28)


### Bug Fixes

* **codec:** reject hex field values that are not an even number of hex digits ([77d2ceb](https://github.com/myq1991/netkitty/commit/77d2ceb34a1fe109e4eb074436a271657a456861))


### Upgrade note

Only input that is not hex is affected: encode now rejects a hex field's value unless it is an even
number of hex digits (either case) or empty, with `must match format "hex"` at the layer and field
path. Every value decode produces passes (the fixtures and the local captures re-encode byte for byte as
before), so a decode → edit → encode workflow sees the error only where an edit put in something that is
not hex.

### Behaviour changes (check before upgrading)

#### Hex fields are validated
- Every hex field of the built-in schemas (406 schema nodes: top level, nested, in arrays and in item
  variants) carries `format: 'hex'`, derived from `contentEncoding: 'hex'` the way `ipv4`/`ipv6`/`mac`
  derive theirs; a custom codec's hex fields get it too. The published schema (`PROTOCOL_SCHEMA`,
  `CODEC_SCHEMAS`) shows it, so an editor can check a value before encoding. A consumer compiling that
  schema with its own Ajv registers `hex` as it does `mac`: an even number of `[0-9a-fA-F]`.
- Rejected: spaces anywhere (`00 11`), a `0x` prefix, any other character, and an odd digit count.
  Nothing is tolerated or normalised. Before, such a value was written with no warning or error, and
  differently per field: `raw.data` stopped at the first non-hex character and dropped an odd last digit
  (`00 11` → `00`, `abc` → `ab`), while `trailer.data`, IEC 104 `trailing` and the other fields
  converted with `HexToBuffer` wrote ⌈digits ÷ 2⌉ octets: those before the first bad character, behind
  zero padding, with an odd count padded in front (`00 11` → `000000`, `0x11` → `0000`, `abc` → `0abc`).
- A number given for a hex field is coerced to its decimal digits (Ajv `coerceTypes`), so
  `verificationTag: 0xabcd` became `"43981"`. An odd count of digits is now rejected; an even one is
  still read as hex digits. Give hex fields strings.
- `eth`/`vlan`/`hsr` `etherType` reported a non-hex value as the internal error `Encode error: The value
  of "end" is out of range…`; it now fails validation like every other hex field.
- A GOOSE `Unknown` item's `value` that is not hex now fails validation at `goosePdu.allData[i].value`
  instead of encoding with the warning `Invalid hex value, item ignored`.

#### Fields now declared as hex
- These were read and written as hex but had no `contentEncoding`, so they get the check too, and an
  editor can show them as hex: `tls-appdata.appData`, `tls-ccsp.change_cipher_spec_message`,
  `tls-heartbeat.payloadMessage`; in `tls-handshake.messagedata`, `cipherSuites[]`, `cipherSuite`,
  `compressionMethods[]`, `compressionMethod` and, in `extensions[]`, `type`, `groups[]`,
  `signatureAlgorithms[]`, `ecPointFormats[]`, `modes[]`, `keyShares[].group` and `keyShare.group`; the
  `controlField` of `IEC104_I_Frame`, `IEC104_S_Frame` and `IEC104_U_Frame`; the F_SG_NA_1 `Segment` of
  `IEC104_I_Frame`; and `snap.ouiProtocol`.





# [2.5.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.4.0...@netkitty/codec@2.5.0) (2026-11-27)


### Bug Fixes

* **codec:** read IEC 104 information objects at their element size ([a51e05c](https://github.com/myq1991/netkitty/commit/a51e05c597bff96120943688d201ffa667d6f9d3))


### Upgrade note

Only malformed IEC 104 I-frames decode differently: where the APDU length does not match NumIx
information objects of the type, objects are now read at the type's element size from the start of the
object area (as tshark reads them), the octets after the last whole object come back in a new `trailing`
field, and an error names both lengths. Frames whose length matches decode as before; decoding the local
captures gives the same trees as 2.4.0.

### Behaviour changes (check before upgrading)

#### IEC 104 information objects at their element size
- Objects are read one after another at the element size IEC 60870-5-101 gives for the type (the sizes of
  Wireshark's asdu_length table; F_SG_NA_1 is NOF + NOS + LOS + its LOS segment octets), and only while a
  whole object lies inside the APDU. Before, the object area was split evenly by NumIx (object i at
  i × (APDU length − 10) / NumIx), so a malformed frame decoded wrong addresses and values (an IOA of
  1310720 or 11141120 instead of 2, a SIQ from the wrong octet).
- The octets after the last whole object up to the APDU end are kept as `trailing` (hex) and reported as
  an error at path `trailing`: `Invalid APDU length: APDU length 20, but 2 information object(s) of type
  100 take APDU length 18; the 2 octet(s) after them are kept as trailing`, or `Short ASDU: APDU length
  16, but 2 information object(s) of type 100 need APDU length 18: 1 decoded; …` when the APDU is too
  short for NumIx objects (the incomplete object is part of `trailing`). A capture cut inside the APDU
  says how many octets were captured.
- Encode writes the objects the same way and `trailing` after them, so a malformed frame re-encodes byte
  for byte with the APDU length left out. Before, octets between objects were lost (22 → 21 octets) or,
  for a short area, added (18 → 20). An explicit APDU length is written as given and no longer spaces the
  objects.
- A read command written by 2.3.0 or earlier (4 octets per object) now reads its second address from the
  octets the standard puts there (`010000aa020000bb` gives addresses 1 and 682, with `00bb` trailing).

### Known limitations
- Reserved bits of IEC 104 quality descriptors (e.g. SIQ bits 2–4) decode into no field and re-encode as 0.
- IEC 104 VTI decodes unsigned (tshark reads it as signed 7-bit).





# [2.4.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.3.0...@netkitty/codec@2.4.0) (2026-11-27)


### Bug Fixes

* **codec:** keep GOOSE allData items of unsupported types as Unknown ([8ade42f](https://github.com/myq1991/netkitty/commit/8ade42f4f3038f9fddf9325fd0131bf99dca2f6a))
* **codec:** write an IEC 104 read command object as its address alone ([3d3ae63](https://github.com/myq1991/netkitty/commit/3d3ae631fb2a540d86973f1ef093c92d8ef71f39))


### Upgrade note

Decoded trees change in two places: an IEC 104 read command (C_RD_NA_1, type 102) decodes each object
as `{address}` without the READ octet the standard does not have, and a GOOSE `allData` item of a type
the codec does not decode by field comes back as `{dataType: 'Unknown', tag, value}` instead of being
dropped. A read command now encodes 3 octets per object (it was 4). Decoding the local captures gives the
same trees as 2.3.0.

### Behaviour changes (check before upgrading)

#### IEC 104 read command (C_RD_NA_1)
- Decode: each IOA item is `{address}`; `READ` is no longer emitted. Before, decode read a READ octet
  after each address: past the end of a one-object frame (it came back 0, with no error), the next
  address's first octet in a longer one (a wrong value).
- Encode: each object is its 3-octet address, so a read command built from the old input is one octet
  shorter per object (`680d00000000660105000100010000` for one object at address 1). A `READ` given is
  not written; it records the warning `A read command (C_RD_NA_1) carries no information element after
  the address: READ is not written`.
- Schema: the type-102 item requires `address` only; `READ` stays optional and hidden for old input, and
  the branch has `additionalProperties: false`. `{address: 1}` now validates (it failed with "must have
  required property 'SPI'", from the first anyOf branch).

#### GOOSE allData items of unsupported types
- An item whose tag GOOSE has no field layout for (binary-time [12], bcd [13], mMSString [16], array
  [1], a high-tag-number form, …) decodes as `{dataType: 'Unknown', tag: '<identifier octets hex>',
  value: '<content octets hex>'}`, with `encoding.lengthOctets` when its length is not minimal, also
  inside a Structure. Before, it was dropped without an error: `allData` then held fewer items than
  `numDatSetEntries`, and re-encode wrote a shorter frame.
- Encode writes an Unknown item back from its octets, so it can be edited as hex. `tag` must be 1–4
  octets of hex (a schema pattern); a `value` that is not hex records `Invalid hex value, item ignored`
  and the item is left out.
- Code that switches over `allData[].dataType` must handle `'Unknown'`.

### Known limitations
- IEC 104: VTI decodes unsigned (tshark reads it as signed 7-bit). Types 40, 107 and 120–127 are checked
  against the standard's element sizes only (no capture has them).
- GOOSE: Unknown items carry their octets only (binary-time, bcd, … are not decoded into fields); a
  goosePdu carrying an element the decoder does not know still decodes as `raw`; a boolean TRUE other
  than `01` re-encodes as `01`; a constructed goosePdu tag other than `61` re-encodes as `61`; strings
  decode as ASCII. SV gets no encoding hints.





# [2.3.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.2.0...@netkitty/codec@2.3.0) (2026-11-27)


### Bug Fixes

* **codec:** decode ICMP, OSPF and NHRP behind AH or an IPv6 extension header ([18aaa37](https://github.com/myq1991/netkitty/commit/18aaa377cee8d83232bb8afb513a2d8024a66a57))


### Features

* **codec:** list next layers by the IP version they run over ([2769a8a](https://github.com/myq1991/netkitty/commit/2769a8a962df83e36f5b19f1baf4efbd7d26911b))


### Upgrade note

The editor graph no longer offers a header on an IP version it does not run over, and
`checkConsistency()` reports such a placement. ICMP, OSPF and NHRP behind AH or an IPv6 extension
header now decode as themselves instead of `raw`. Decoding the local captures gives the same trees as
2.2.0, and encode output is unchanged.

### Behaviour changes (check before upgrading)

#### allowedNextLayers() by IP version
- ICMP runs over IPv4; ICMPv6, OSPFv3 and the IPv6 Hop-by-Hop header run over IPv6, Hop-by-Hop directly
  after the IPv6 header. They share the ipproto namespace, so they used to be listed under either
  version, and a layer built there decoded back as `raw`. Entries removed from the menu: under `ipv4`
  icmpv6, ipv6-hopopt and ospfv3; under `ipv6` icmp; under `ipv6-hopopt` icmp and ipv6-hopopt; under
  `ah` ipv6-hopopt. `childDiscriminator()` returns `null` for those pairs.
- A parent that does not say which IP version it rides on (AH) still lists both versions' children,
  unless the new `options.ancestors` gives the layers beneath it:
  `allowedNextLayers('ah', {ancestors: ['eth', 'ipv4']})`. `childDiscriminator()` takes the same option.
- Encode still infers a left-out parent field from the full graph (`ipv4.protocol` is still 89 for
  eth/ipv4/ospfv3), so a deliberately unusual stack can be crafted.
- OSPFv2 (`ospf`) stays listed under IPv6 and decodes there, although RFC 2328 runs it over IPv4 only.

#### checkConsistency()
- New issue `kind: 'carrier'` for a child on an IP version it does not run over (OSPFv3 over IPv4, with
  or without AH between them; ICMP over IPv6; no IP layer at all) or a Hop-by-Hop header that does not
  directly follow the IPv6 header. `field` / `actual` are the parent's demux field as given (`''` when it
  has none) and `suggestion` is `null`. Existing issues now carry `kind: 'discriminator'`.
- The parameter type is `CodecEncodeInput[]`, so encode input type-checks as well as decode results
  (only `id` and `data` are read). Issues come back sorted by layer index.

#### Decode behind AH or an IPv6 extension header
- ICMP accepts Next Header 1 from AH when the nearest IP layer is IPv4 (it read only the IPv4 protocol
  field). OSPF and NHRP bound themselves by what the nearest IP layer's length leaves, instead of the
  IPv4 Total Length / IPv6 Payload Length of the layer right below, which AH and Hop-by-Hop do not have.
  All three decoded as `raw` there before.
- Side effect for OSPF / NHRP: under an IPv4 Total Length of 0 (segmentation offload) they now decode
  as OSPF / NHRP; they used to be left to `raw`.

### Additions
- `BaseHeader.ipVersions` / `directlyAfterIP` (static `IP_VERSIONS` / `DIRECTLY_AFTER_IP`) for custom
  codecs, read by `allowedNextLayers()` and `checkConsistency()`.
- `allowedNextLayers(parent, {ancestors})`, `childDiscriminator(parent, child, {ancestors})`, and
  `ConsistencyIssue.kind`.





# [2.2.0](https://github.com/myq1991/netkitty/compare/@netkitty/codec@2.1.0...@netkitty/codec@2.2.0) (2026-11-27)


### Bug Fixes

* **codec:** compute DNP3 data-block CRCs from a new userData field ([fcbf954](https://github.com/myq1991/netkitty/commit/fcbf9546c7f854eb1139b4f7bb227ac400d0721a))
* **codec:** count the IEC 104 information objects from IOA when left out ([d89d78c](https://github.com/myq1991/netkitty/commit/d89d78c5129fc84bc40444354e6b295bae205416))
* **codec:** default the IEC 104 U-frame and S-frame control field to its format ([c768977](https://github.com/myq1991/netkitty/commit/c768977c0fb972916f728ae64aa0dcd2b32145d1))
* **codec:** default the signature fields match() checks ([cd44c7b](https://github.com/myq1991/netkitty/commit/cd44c7b6a75f0db58d4c7bbd4f9b46ee378d8a0b))
* **codec:** keep a GOOSE or SV PDU with malformed BER as raw ([9ae2cda](https://github.com/myq1991/netkitty/commit/9ae2cda5a44c59327f571addbe3b02275710e511))
* **codec:** keep a tls-handshake Hello cut short by the capture as raw ([2bc0671](https://github.com/myq1991/netkitty/commit/2bc0671f54fb20bb9f6d5b4272f2480ac3f9d363))
* **codec:** keep a wrong-size IPv6 Hop-by-Hop option as a Custom item ([1c57d2a](https://github.com/myq1991/netkitty/commit/1c57d2a65b7697532bb80cacc9a872fa8a48e603))
* **codec:** keep bytes past a GOOSE or SV Length as a trailer layer ([3aa7d81](https://github.com/myq1991/netkitty/commit/3aa7d814d9153e1399abf4a05a8463e0a68639bc))
* **codec:** keep bytes past an IP or 802.3 length as a trailer layer ([b6bc47d](https://github.com/myq1991/netkitty/commit/b6bc47d2e013df5eaab2867c9a8f4ac4292620bb))
* **codec:** keep the Ethernet padding after an ARP packet as a trailer ([fe4eca6](https://github.com/myq1991/netkitty/commit/fe4eca62305d7b54b211f25acb7e84ddf1f06468))
* **codec:** lay out IEC 104 elements as IEC 60870-5-101 defines them ([8eb7a5d](https://github.com/myq1991/netkitty/commit/8eb7a5dec85eeed824dd969eaec2cf4425c74534))
* **codec:** mark every node of the GOOSE encoding hints hidden ([935644e](https://github.com/myq1991/netkitty/commit/935644e7f07892c28dac9d4763822c84728886a3))
* **codec:** re-encode GOOSE with the BER lengths and INTEGER widths it was captured with ([2f6ac64](https://github.com/myq1991/netkitty/commit/2f6ac643556f8a781eaaf02ea3ff4d777b32e740))
* **codec:** report IOA items of an unknown IEC 104 type id instead of failing ([ff8d7c9](https://github.com/myq1991/netkitty/commit/ff8d7c920346b6943b7ca0d554a5d95a3a7c2228))
* **codec:** write a tls-handshake body that matches its handshake type ([0415333](https://github.com/myq1991/netkitty/commit/0415333215a85c3425838e5e4634c203b7db717b))


### Features

* **codec:** add OSPFv3 (RFC 5340) as its own header ([fc9a756](https://github.com/myq1991/netkitty/commit/fc9a756dcb594b3cbbc4881b028f76a6ec2f7bef))


### Upgrade note

Decoded trees change shape: bytes past a layer's own length (Ethernet padding) come back as a `trailer`
layer instead of inside the innermost layer or a trailing `raw`; DNP3 frames whose block CRCs check decode
as `userData` instead of `payload`; OSPF version 3 decodes as the new `ospfv3`; GOOSE trees carry hidden
`encoding` hints and malformed GOOSE / SV PDUs decode as `raw`; IEC 104 types 40, 107 and 120–127 read
their elements at the offsets IEC 60870-5-101 defines.

Encode output changes where fields are left out: signature fields that match() checks now have schema
defaults (a saved template without `rtp.version` now sends 2; a U-frame from `{}` is STARTDT act). Some
input no longer validates: IEC 104 `NOS` above 255 and the old type-127 `{NOF, SCQ}` shape. Subclasses of
`Goose` that override its protected BER helpers break. Read "Behaviour changes" below before upgrading.

### Behaviour changes (check before upgrading)

#### Ethernet padding is a `trailer` layer
- IPv4 bounds its payload by Total Length, IPv6 by Payload Length, Ethernet / 802.1Q by the 802.3
  length, GOOSE and Sampled Values by their Length, and an Ethernet/IPv4 ARP packet ends after its 28
  octets. Bytes past that end become a new
  `trailer` layer (`{data: '<hex>'}`, `protocol: false`) at the
  end of the layer list. Before, they were part of the innermost layer (an ICMP echo padded to 60 octets
  showed the padding in `icmp.message`, a UDP payload gained it) or a trailing `raw` layer (after
  LLC / STP, ARP, GOOSE and SV). Across the local captures the trailer bytes equal tshark's
  `eth.padding` + `eth.trailer` on every frame where both see one (15,366 frames).
- Padding after a TCP segment with no payload no longer decodes as an application layer: across the
  local captures, padding used to decode as CMS, NBSS, COTP or a TLS record on their ports.
- A length of 0 (segmentation offload), one longer than the bytes captured, or one shorter than its own
  header sets no bound: those frames decode as before. Nested IP layers each bound their own payload, so
  IP in GRE can end with two trailers.
- Encode writes `trailer` bytes after every other layer and after every computed length and checksum, so
  a left-out IPv4 Total Length, IPv6 Payload Length, 802.3 length or checksum no longer counts the
  padding (before: Total Length 32 → 46 for a padded echo, 802.3 length 38 → 45). A layer given after a
  `trailer` is written before it, with a warning.
- `allowedNextLayers()` lists `trailer` after every layer (after `raw`); `checkConsistency()` never flags
  it; `summary()` skips it like `raw`.
- Custom codecs: `BaseHeader.payloadEnd()` (decode only) lets a header with its own length field set the
  same bound.

#### DNP3 data blocks
- New field `userData`: the transport header + application data with the per-block CRCs removed. Left out
  of nothing else, encode splits it into 16-octet blocks and appends each block's CRC-16/DNP.
- Decode emits exactly one of the two: `userData` when every block CRC checks (`userData: ''` for a frame
  with no user data), otherwise the verbatim `payload` plus a `warning` per bad or truncated block.
  Readers of `dnp3.payload` must read `userData` for well-formed frames.
- Encode: a non-empty `payload` is written verbatim and wins (to craft a bad CRC); `userData` given as
  well is ignored with a warning. `payload: ''` counts as left out. A left-out `length` is 5 + the
  user-data octets of whichever field is written.

#### OSPFv3 is its own header
- New header `ospfv3` (RFC 5340): 16-octet header with `instanceId`, Hello decoded field by field
  (`interfaceId`, `routerPriority`, `options`, intervals, DR/BDR, `neighbors`), other types kept as
  `rawBody`. `packetLength` and `checksum` (IPv6 pseudo-header, over Packet Length) are computed when left
  out. It runs over IPv6 only; OSPFv3 over IPv4 (RFC 7949) is not supported and decodes as raw.
- `ospf` now matches version 2 only and has `version` default 2. Protocol 89 with version 3 over IPv6
  decodes as `ospfv3` (it used to decode as `ospf` with the v2 layout); other versions decode as raw.
  `ospf` given `version: 3` on encode still writes the v2 layout, with a warning pointing to `ospfv3`.

#### IEC 104
- `numberOfObject` is computed when left out: the number of IOA items (for SQ=1, the elements). The items
  written always come from `IOA`: an explicit count that differs is written as given, every item is still
  written, and a warning is recorded. Before, a left-out or 0 count dropped every item silently, and a
  larger count failed with an encode error. More than 127 items: the count is clamped to 127 with a
  warning.
- A U-frame built from empty data is STARTDT act (`controlField` default `07000000`, `680407000000`)
  instead of `680400000000`, which re-decoded as an I-frame. An S-frame from empty data is
  `680401000000` (6 octets) instead of `680101`.
- `apciType` (I / S / U) lost its numeric `minimum` / `maximum` (it is a string).

#### tls-handshake
- Only ClientHello and ServerHello build a body from fields. Every other type writes `messagedata.raw`, or
  nothing when it is left out, so `{}` is an empty HelloRequest (`160303000400000000`) instead of a 6-byte
  zero body. Hello fields given under another type are dropped with a warning.
- In a Hello, a left-out `random` is 32 zero octets and a left-out ServerHello `cipherSuite` /
  `compressionMethod` is zeros of its size, so a Hello built from its type alone re-decodes as a Hello.
- A captured ServerHelloDone no longer gains 6 octets on re-encode.

#### GOOSE and Sampled Values
- GOOSE re-encodes with the BER length forms and INTEGER widths it was captured with. Before, a device
  that writes long-form lengths or fixed 4-octet INTEGERs (timeAllowedtoLive, stNum, sqNum, confRev,
  numDatSetEntries, INT32 items) got a shorter frame back: 798 of 8693 GOOSE frames in one substation
  capture. Decode records only the forms that are not minimal, in a hidden `encoding` node on `goosePdu`
  (`lengthOctets`, and `{lengthOctets?, width?}` per field) and on each `allData` item (`lengthOctets`,
  `width` on INT items, `content` hex on FLOAT32). Encode uses a hint while the value still fits and
  writes the minimal form otherwise; a tree without hints encodes exactly as before.
- FLOAT32 items decode the 4 octets after the exponent-width octet. Before, the goosePdu span was one
  octet short after a long-form length, so the last item lost its final octet (0.0 decoded as
  3.85e-34, and the lost octet became a stray `raw` layer). FLOAT64 (width 11) decodes as its value with
  a warning; other forms decode as 0 with an error; both, and NaN, re-emit their captured octets. -0.0
  encodes as `80000000`.
- A goosePdu or savPdu whose BER cannot be walked strictly (an element that runs past its parent or
  Length, octets left over, unknown, repeated or out-of-order goosePdu elements) decodes as `raw` with
  the error `Malformed goosePdu, kept as raw: …` instead of partial fields that re-encoded to a different
  PDU.
- GOOSE / SV `length` now bounds the PDU: a decoded tree edited to a different PDU size must leave
  `length` out to have it recomputed (an explicit value is written as given).
- Subclasses of `Goose`: the protected `decodeDataTLVItem` takes `BERElement[]`, `encodeDataTLVItem`
  returns `Buffer[]`, and `TLVInstance` / `TLVChild` are gone.

#### IEC 104 element layouts
- Type 32 (M_ST_TB_1) wrote the CP56Time2a minute IV flag into the high milliseconds octet, so a time
  tag with milliseconds ≥ 32768 re-encoded wrong.
- Types 40, 107 and 120–126 read and write their elements as IEC 60870-5-101 defines them, so the same
  bytes decode to different values (same field names): 40 M_EP_TF_1 has QDP in its own octet (11
  octets, CP16Time2a at +5, CP56Time2a at +7); 107 C_TS_TA_1 has a 16-bit TSC (9 octets); file transfer
  has NOF 2 octets, NOS 1 and LOF 3 (122 / 123 little-endian like the rest; 126's CP56Time2a at +9).
- Type 127 F_SC_NB_1 is QueryLog: `{address, NOF, RangeStartTime, RangeStopTime}` (two CP56Time2a). The
  old `{NOF, SCQ}` input no longer validates.
- Schema: `NOS` maximum 65535 → 255 (larger input is now rejected), `LOF` maximum → 16777215, `TSC` →
  65535; type 126's `LOS` is `SOF` (Status Of File), as decode already produced.
- An unknown type id with IOA items records `Type id N has no element layout: the IOA items are not
  written` (the unparsed ASDU in `raw` is still written) instead of an encode error.

#### tls-handshake cut short by the capture
- A Hello whose body runs past the captured bytes (a ClientHello split across TCP segments) decodes as
  `messagedata.raw` with the error `… the body continues past the captured bytes`, so it re-encodes
  byte-exact. Before, a segment that ended exactly at an extension boundary decoded as a structured Hello
  and re-encode rewrote the extensions length. Cut-short Hellos that already decoded raw keep their shape;
  their error text changes.

#### IPv6 Hop-by-Hop
- A fixed-size option with the wrong size decodes as a Custom item instead of a typed item that failed
  encode validation.

#### Signature defaults
- Fields a header's match() checks now have schema defaults, so the header built from `{}` re-decodes as
  itself: STUN / DHCP / PPTP / Zabbix magic cookies, BGP marker, Wake-on-LAN sync stream, version fields
  (NetFlow 5, sFlow 5, IPFIX 10, Diameter 1, HART-IP 1, LDP 1, SLP 2 / 1, RTP 2, KNXnet/IP 06/10,
  TACACS+ 0xc, RIP 2, RIPng 1, DTLS fefd, QUIC v1 with `headerForm` and `fixedBit` true — also filled
  when `firstByte` is given without them), message types (R-GOOSE 0xA1, WireGuard 1, MQTT
  PINGREQ, RTCP RR, OPC UA HEL, SLMP 0x5000, LACP 1, Marker 2) and Babel / Elasticsearch / CODESYS /
  SMB / BACnet signatures. Only input that leaves these fields out changes; decoded trees carry them.

### Additions
- Headers `trailer` and `ospfv3`.
- Fixtures from real captures for GOOSE (long-form lengths, fixed-width INTEGERs, a minimal device), SV
  and GOOSE with trailers, IEC 104 type 32, a cut-short TLS ClientHello and a TLS ServerHelloDone.
- `BaseHeader.payloadEnd()` for custom codecs.
- Test gate: every header built from `{}` under its usual parent re-decodes as itself.

### Known limitations
- Trailer layers are always written at the end of the packet, so a trailer that decode placed inside a
  tunnel (between an inner and an outer IP datagram) moves to the end when the lengths are left out.
- An 802.3 length below 3 (shorter than an LLC header) sets no bound.
- OSPFv3 over IPv4 (RFC 7949) is not supported.
- IEC 104: C_RD_NA_1 (102) decodes and encodes a READ octet the standard does not have, so a captured read
  command gains an octet on re-encode; VTI decodes unsigned (tshark reads it as signed 7-bit). Types 40,
  107 and 120–127 are checked against the standard's element sizes only (no capture has them).
- GOOSE: a goosePdu carrying an element the decoder does not know, such as the optional `security [12]`
  element, or a repeated or out-of-order one, now decodes as `raw` as a whole (it still re-encodes
  byte-exact, but its fields cannot be edited). Unknown allData item tags (array, binary-time, bcd, mMSString, …) are dropped; a boolean TRUE
  other than `01` re-encodes as `01`; a constructed goosePdu tag other than `61` re-encodes as `61`;
  GOOSE strings and SV svID / datSet decode as ASCII, so octets ≥ 0x80 lose bit 7. SV gets no encoding
  hints, so a non-minimal SV length form is not kept.
- Where a given length positions what follows (QUIC connection IDs, S7comm parameter/data, Diameter AVPs,
  AMQP frame end, …), an explicit length that disagrees with the data reshapes the packet the way decode
  would read it.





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
