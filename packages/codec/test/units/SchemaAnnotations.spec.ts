import {test} from 'node:test'
import assert from 'node:assert'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'
import {codec} from '../lib/RoundTrip'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {CodecSchema} from '../../src/types/CodecSchema'
import {tsharkAvailable, tsharkFields} from '../lib/Tshark'

/**
 * Gates for the declarative editor annotations on CODEC_SCHEMAS (closures stripped, exactly what a
 * GUI form generator reads). Every gate discovers the annotations from the schemas, so a newly
 * annotated field is covered automatically:
 *  - readOnly:       encode ignores the value — mutating (or deleting) it never changes the bytes.
 *  - autoCalculated: encode computes the value when it is left out — deleting it re-encodes to bytes
 *                    that re-decode to a non-default value.
 *  - byteAlignment:  encode pads the field to a multiple of N bytes.
 * Each annotation must be exercised by at least one well-formed packet: the fixture corpus plus the
 * CONSTRUCTED packets below, which build the shapes the corpus lacks (TCP-framed Kerberos/NFS, binary
 * SSH/Memcached, RTP CSRC/extension, RTCP report block, IGMPv3 query, Teredo authentication, L2TP offset,
 * R-GOOSE init vector, a padded SCTP chunk, an iSCSI AHS, S7comm data, populated DNS-family record sections,
 * an RMCP ASF message with data, a GRE checksum).
 */

const SCHEMAS: {[id: string]: any} = Object.fromEntries(codec.CODEC_SCHEMAS.map((codecSchema: CodecSchema): [string, any] => [codecSchema.id, codecSchema.schema]))

type Layers = CodecEncodeInput[]

type DataNode = {path: (string | number)[], schemaPath: string, schema: any, value: unknown, underReadOnly: boolean}

type Packet = {name: string, buffer: Buffer}

function clone<T>(value: T): T {
    return JSON.parse(JSON.stringify(value))
}

function resolve(root: any, node: any): any {
    if (!node || !node.$ref) return node
    return node.$ref.replace(/^#\//, '').split('/').reduce((cursor: any, key: string): any => (cursor ? cursor[key] : undefined), root)
}

// The schema node (and its schema path segment) describing `value` stored under `key` of `node`. Array
// items resolve through `items` (an anyOf item picks the branch whose properties/consts fit the value);
// object keys through `properties`, or the anyOf branch that declares the key.
function childSchema(root: any, node: any, key: string | number, value: unknown): {schema: any, segment: string} {
    node = resolve(root, node)
    if (typeof key === 'number') {
        const items: any = resolve(root, node ? (Array.isArray(node.items) ? node.items[key] : node.items) : undefined)
        if (items && Array.isArray(items.anyOf) && value !== null && typeof value === 'object') {
            for (let i: number = 0; i < items.anyOf.length; i++) {
                const branch: any = resolve(root, items.anyOf[i])
                if (!branch || !branch.properties) continue
                const keysFit: boolean = Object.keys(value as object).every((k: string): boolean => k in branch.properties)
                const constsFit: boolean = Object.entries(branch.properties).every(([k, v]: [string, any]): boolean => v.const === undefined || (value as any)[k] === v.const)
                if (keysFit && constsFit) return {schema: branch, segment: `[]<${i}>`}
            }
        }
        return {schema: items, segment: '[]'}
    }
    if (node && node.properties && node.properties[key]) return {schema: resolve(root, node.properties[key]), segment: `.${key}`}
    if (node && Array.isArray(node.anyOf)) {
        for (let i: number = 0; i < node.anyOf.length; i++) {
            const branch: any = resolve(root, node.anyOf[i])
            if (branch && branch.properties && branch.properties[key]) return {schema: resolve(root, branch.properties[key]), segment: `<${i}>.${key}`}
        }
    }
    return {schema: undefined, segment: `.${key}`}
}

// Every value in a layer's decoded data (containers and leaves) with its schema node and schema path.
function* dataNodes(root: any, data: unknown, schema: any, path: (string | number)[], schemaPath: string, underReadOnly: boolean): Generator<DataNode> {
    if (data === null || typeof data !== 'object') return
    const entries: [string | number, unknown][] = Array.isArray(data) ? data.map((v: unknown, i: number): [number, unknown] => [i, v]) : Object.entries(data)
    for (const [key, value] of entries) {
        const child: {schema: any, segment: string} = childSchema(root, schema, key, value)
        const childPath: (string | number)[] = [...path, key]
        const childSchemaPath: string = schemaPath + child.segment
        if (!Array.isArray(data)) yield {path: childPath, schemaPath: childSchemaPath.replace(/^\./, ''), schema: child.schema, value: value, underReadOnly: underReadOnly}
        yield* dataNodes(root, value, child.schema, childPath, childSchemaPath, underReadOnly || !!(child.schema && child.schema.readOnly))
    }
}

// Every schema node carrying `keyword`, as its schema path (same notation as dataNodes).
function annotated(keyword: string): {id: string, schemaPath: string, node: any}[] {
    const found: {id: string, schemaPath: string, node: any}[] = []
    for (const [id, root] of Object.entries(SCHEMAS)) {
        const walk: (node: any, schemaPath: string) => void = (node: any, schemaPath: string): void => {
            if (!node || typeof node !== 'object') return
            if (schemaPath && node[keyword] !== undefined) found.push({id: id, schemaPath: schemaPath.replace(/^\./, ''), node: node})
            for (const [key, child] of Object.entries(node.properties ? node.properties : {})) walk(child, `${schemaPath}.${key}`)
            if (node.items && !Array.isArray(node.items)) {
                if (Array.isArray(node.items.anyOf)) node.items.anyOf.forEach((branch: any, i: number): void => walk(branch, `${schemaPath}[]<${i}>`))
                else walk(node.items, `${schemaPath}[]`)
            }
            if (Array.isArray(node.anyOf)) node.anyOf.forEach((branch: any, i: number): void => walk(branch, `${schemaPath}<${i}>`))
        }
        walk(root, '')
    }
    return found
}

function getPath(data: any, path: (string | number)[]): any {
    return path.reduce((cursor: any, key: string | number): any => (cursor === null || cursor === undefined ? undefined : cursor[key]), data)
}

function setPath(data: any, path: (string | number)[], value: unknown): void {
    const parent: any = getPath(data, path.slice(0, -1))
    const key: string | number = path[path.length - 1]
    if (value === undefined) delete parent[key]
    else parent[key] = value
}

// A different, schema-valid value of the same type; undefined when there is nothing to vary.
function mutated(value: unknown, schema: any): unknown {
    if (typeof value === 'number') {
        const maximum: number | undefined = schema && typeof schema.maximum === 'number' ? schema.maximum : undefined
        return maximum !== undefined && value + 1 > maximum ? value - 1 : value + 1
    }
    if (typeof value === 'boolean') return !value
    if (typeof value === 'string') return schema && schema.contentEncoding === 'hex' ? `${value}ab` : `${value}x`
    if (Array.isArray(value) && value.length && value.every((item: unknown): boolean => item === null || typeof item !== 'object')) return value.slice(0, -1)
    return undefined
}

function schemaDefault(value: unknown, schema: any): unknown {
    if (schema && schema.default !== undefined) return schema.default
    if (typeof value === 'number') return 0
    if (typeof value === 'string') return ''
    return false
}

async function decodeLayers(buffer: Buffer): Promise<Layers> {
    return (await codec.decode(buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

async function encodeHex(layers: Layers): Promise<string> {
    return (await codec.encode(clone(layers))).packet.toString('hex')
}

// Remove every auto-calculated field so a hand-assembled packet gets consistent lengths/checksums.
function withoutAutoCalculated(layers: Layers): Layers {
    const stripped: Layers = clone(layers)
    for (const layer of stripped) {
        const root: any = SCHEMAS[layer.id]
        const doomed: (string | number)[][] = []
        for (const node of dataNodes(root, layer.data, root, [], '', false)) if (node.schema && node.schema.autoCalculated) doomed.push(node.path)
        for (const path of doomed) setPath(layer.data, path, undefined)
    }
    return stripped
}

async function fixtureLayers(name: string): Promise<Layers> {
    return decodeLayers(LoadPacket(name).buffer)
}

async function fixtureLayer(name: string, id: string): Promise<CodecEncodeInput> {
    const layer: CodecEncodeInput | undefined = (await fixtureLayers(name)).find((candidate: CodecEncodeInput): boolean => candidate.id === id)
    assert.ok(layer, `fixture ${name} has no '${id}' layer`)
    return layer!
}

// eth/ipv4/tcp from a TCP fixture, re-pointed at `port`.
async function tcpStack(port: number): Promise<Layers> {
    const stack: Layers = (await fixtureLayers('memcached/get')).slice(0, 3)
    stack[2].data.srcport = 40000
    stack[2].data.dstport = port
    return stack
}

async function build(layers: Layers): Promise<Buffer> {
    return (await codec.encode(withoutAutoCalculated(layers))).packet
}

// Add one resource record to every record section of a DNS-family message (counts kept in step, they
// are honoured verbatim, not derived).
async function withAllSections(fixture: string, id: string): Promise<Buffer> {
    const layers: Layers = await fixtureLayers(fixture)
    const message: any = layers[layers.length - 1].data
    assert.strictEqual(layers[layers.length - 1].id, id)
    const record: object = {name: {value: 'host.local'}, type: 1, class: 1, ttl: 120, rdata: 'c0a80001'}
    for (const [section, count] of [['answers', 'ancount'], ['authorities', 'nscount'], ['additionals', 'arcount']]) {
        message[section] = [...(message[section] ? message[section] : []), clone(record)]
        message[count] = message[section].length
    }
    return build(layers)
}

const CONSTRUCTED: {name: string, build: () => Promise<Buffer>}[] = [
    {
        name: 'gre with a checksum',
        build: async (): Promise<Buffer> => build([...(await fixtureLayers('memcached/get')).slice(0, 2), {id: 'gre', data: {flags: {checksum: true}}}, {id: 'ipv4', data: {sip: '1.1.1.1', dip: '2.2.2.2'}}, {id: 'udp', data: {srcport: 1, dstport: 2}}, {id: 'raw', data: {data: 'aabbcc'}}])
    },
    {
        name: 'rmcp asf presence pong',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('rmcp/asf-presence-ping')
            Object.assign(layers[layers.length - 1].data.asf, {type: 0x40, data: '000011be000000008100000000000000'})
            return build(layers)
        }
    },
    {name: 'kerberos over TCP', build: async (): Promise<Buffer> => build([...await tcpStack(88), await fixtureLayer('kerberos/asreq', 'kerberos')])},
    {name: 'nfs over TCP', build: async (): Promise<Buffer> => build([...await tcpStack(2049), await fixtureLayer('nfs/getattr-udp', 'nfs')])},
    {
        name: 'ssh binary packet',
        build: async (): Promise<Buffer> => build([...await tcpStack(22), {id: 'ssh', data: {isIdentification: false, paddingLength: 4, data: '0a0b0c0d0e0f00000000'}}])
    },
    {
        name: 'memcached binary request',
        build: async (): Promise<Buffer> => build([...await tcpStack(11211), {
            id: 'memcached',
            data: {isBinary: true, magic: 128, opcode: 0, keyLength: 3, extrasLength: 0, dataType: 0, status: 0, opaque: 0, cas: '0000000000000000', body: '666f6f'}
        }])
    },
    {
        name: 'rtp with csrc and extension',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('rtp/avp')
            Object.assign(layers[3].data, {csrc: ['11111111', '22222222'], extension: true, extensionHeader: {profile: 1, data: 'aabbccddeeff0011'}})
            return build(layers)
        }
    },
    {
        name: 'rtcp sender report with a report block',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('rtcp/sender-report')
            //Sender info, then one 24-octet report block: SSRC, loss, highest sequence, jitter, LSR, DLSR.
            layers[3].data.body += '0a0b0c0d' + '00000000' + '00001234' + '00000010' + '00000000' + '00000000'
            return build(layers)
        }
    },
    {
        name: 'igmpv3 query',
        build: async (): Promise<Buffer> => build([...(await fixtureLayers('igmp/v2-query')).slice(0, 2), {
            id: 'igmp',
            data: {type: 17, maxRespCode: 100, groupAddress: '0.0.0.0', resvSQRV: 2, qqic: 125, sources: '0a0000010a000002'}
        }])
    },
    {
        name: 'teredo with authentication',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('teredo/origin_ipv6')
            layers[3].data.authentication = {clientId: 'aabb', authData: 'cc', nonce: '0102030405060708', confirmation: 0}
            return build(layers)
        }
    },
    {
        name: 'l2tp with offset',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('l2tp/control-sccrq')
            ;(layers[3].data.flags as any).offset = true
            layers[3].data.offsetPad = 'aabb'
            return build(layers)
        }
    },
    {
        name: 'r-goose with init vector',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('rgoose/goose')
            const session: CodecEncodeInput = layers.find((layer: CodecEncodeInput): boolean => layer.id === 'r-session')!
            ;(session.data.security as any).initVec = '0102030405060708'
            return build(layers)
        }
    },
    {
        name: 'sctp chunk needing padding',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('sctp/init')
            const sctp: any = layers[layers.length - 1].data
            sctp.chunks = [...sctp.chunks, {type: 0, flags: 3, value: '0000000100000002000300000000aabbcc'}]
            return build(layers)
        }
    },
    {
        //A bidirectional SCSI Command (XDWRITEREAD(10), F/R/W set, Expected Data Transfer Length 512, CmdSN 1,
        //ExpStatSN 1) with its Expected Bidirectional Read-Data Length AHS (RFC 7143 §11.2.1.2) of 512
        name: 'iscsi scsi command with additional header segment',
        build: async (): Promise<Buffer> => build([...await tcpStack(3260), {
            id: 'iscsi',
            data: {opcode: 1, final: true, opcodeSpecificFlags: 0x61, initiatorTaskTag: '00000001', opcodeSpecific2: '00000200000000010000000153000000000000000100000000000000', ahs: '0005020000000200'}
        }])
    },
    {
        name: 's7comm with data',
        build: async (): Promise<Buffer> => {
            const layers: Layers = await fixtureLayers('s7comm/setup-communication')
            layers[layers.length - 1].data.data = 'ff0900040001'
            return build(layers)
        }
    },
    {
        name: 'ospfv3 hello',
        build: async (): Promise<Buffer> => build([
            {id: 'eth', data: {dmac: '33:33:00:00:00:05', smac: '02:00:00:00:00:01'}},
            {id: 'ipv6', data: {sip: 'fe80::1', dip: 'ff02::5', hllm: 1}},
            {id: 'ospfv3', data: {routerId: '1.1.1.1', areaId: '0.0.0.0', hello: {interfaceId: 5, designatedRouter: '1.1.1.1', neighbors: ['2.2.2.2']}}}
        ])
    },
    {name: 'dns record sections', build: async (): Promise<Buffer> => withAllSections('dns/response', 'dns')},
    {name: 'mdns record sections', build: async (): Promise<Buffer> => withAllSections('mdns/response', 'mdns')},
    {name: 'llmnr record sections', build: async (): Promise<Buffer> => withAllSections('llmnr/query', 'llmnr')},
    {name: 'nbns record sections', build: async (): Promise<Buffer> => withAllSections('nbns/name-query', 'nbns')}
]

let corpusCache: {name: string, layers: Layers, hex: string}[] | undefined

// Every well-formed packet (decode → encode reproduces it): the fixtures that round-trip plus all
// constructed packets, which must round-trip so they never silently drop out of the gates.
async function corpus(): Promise<{name: string, layers: Layers, hex: string}[]> {
    if (corpusCache) return corpusCache
    const packets: Packet[] = AllPacketFixtureNames().map((name: string): Packet => ({name: name, buffer: LoadPacket(name).buffer}))
    for (const constructed of CONSTRUCTED) {
        const buffer: Buffer = await constructed.build()
        const layers: Layers = await decodeLayers(buffer)
        assert.strictEqual(await encodeHex(layers), buffer.toString('hex'), `constructed packet '${constructed.name}' must round-trip`)
        packets.push({name: `constructed: ${constructed.name}`, buffer: buffer})
    }
    const wellFormed: {name: string, layers: Layers, hex: string}[] = []
    for (const packet of packets) {
        const layers: Layers = await decodeLayers(packet.buffer)
        let hex: string
        try {
            hex = await encodeHex(layers)
        } catch (e) {
            continue
        }
        if (hex === packet.buffer.toString('hex')) wellFormed.push({name: packet.name, layers: layers, hex: hex})
    }
    corpusCache = wellFormed
    return wellFormed
}

/**
 * Corpus cases where deleting an autoCalculated field legitimately does not re-decode to a computed
 * value. Keyed `<packet> · <field>`; each entry says why.
 */
const AUTO_CALCULATED_EXCEPTIONS: {[packetField: string]: string} = {}

/**
 * Captures whose TCP/UDP checksum is not the real one (see AUTO_CALCULATED_BYTE_EXCEPTIONS); found
 * with tshark checksum validation.
 */
const CHECKSUM_NOT_CAPTURED: string[] = [
    'amqp/method',
    'bacnet/who-is',
    'bfd/control-auth',
    'bfd/control-up',
    'c37118/command',
    'cms/associate-request',
    'cms/request-named',
    'coap/get',
    'dhcp/ack',
    'dhcpv6/reply',
    'dhcpv6/solicit',
    'dnp3/read-request',
    'dns/query',
    'dns/response',
    'enip/register-session',
    'ftp/command',
    'geneve/eth-inner-icmp',
    'geneve/ipv4-inner-icmp',
    'http/get',
    'imap/command',
    'irc/command',
    'l2tp/control-sccrq',
    'ldap/bind',
    'llmnr/query',
    'mdns/query',
    'mdns/response',
    'memcached/get',
    'modbus/read-holding-registers',
    'mqtt/connect',
    'mysql/greeting',
    'nbns/name-query',
    'nntp/command',
    'ntp/response',
    'pop3/command',
    'postgresql/query',
    'radius/access-accept',
    'radius/access-request',
    'redis/command',
    'rmcp/asf-ack',
    'rmcp/asf-presence-ping',
    'sip/register',
    'slp/srvloc-v1-attrrqst',
    'smtp/command',
    'snmp/get-request',
    'snmp/get-response',
    'snmp/v1-trap',
    'stun/binding-request',
    'stun/binding-response',
    'tls/change-cipher-spec',
    'tls/server-hello-done',
    'syslog/rfc5424',
    'tacacs/authen-start',
    'tftp/read-request',
    'vxlan/inner-ipv6-icmpv6',
    //synthetic fixtures with a placeholder checksum
    'iec104/i-frame-ioa-65536',
    'iec104/i-frame-mdp-iv',
    'iec104/i-frame-nr-200',
    'iec104/i-frame-sq1',
    'iec104/i-frame-unknown-typeid',
    'iec104/tcp-0x68-not-iec104',
    'ripng/response'
]

/**
 * Corpus cases where deleting an autoCalculated field legitimately re-encodes to different bytes
 * (the capture carries a wrong value, e.g. a checksum left to NIC offload). Keyed
 * `<packet> · <field>`; each entry says why.
 */
const AUTO_CALCULATED_BYTE_EXCEPTIONS: {[packetField: string]: string} = {
    //The transport checksum in these captures is not the real one (tshark: "matches partial checksum,
    //likely caused by TCP checksum offload", or a placeholder in a synthetic fixture). What encode
    //computes for them is checked against tshark's calculated checksum in ChecksumOracle.spec.
    ...Object.fromEntries(CHECKSUM_NOT_CAPTURED.flatMap((name: string): [string, string][] => [
        [`${name} · tcp.checksum`, 'stored transport checksum is not the real one'],
        [`${name} · udp.checksum`, 'stored transport checksum is not the real one']
    ])),
    //UDP behind AH: the synthetic fixture carries 0xbeef; tshark and encode both compute 0x96cf.
    'ah/transport-udp · udp.checksum': 'synthetic fixture checksum; computed value checked against tshark',
    //2 bytes of Ethernet padding decode as UDP payload (IPv4 does not bound its payload by Total
    //Length yet, a todo in RoundTrip.spec), so left-out lengths/checksum cover the padding.
    'udp/baseline · ipv4.length': 'Ethernet padding counted as payload (IPv4 Total Length todo)',
    'udp/baseline · udp.length': 'Ethernet padding counted as payload (IPv4 Total Length todo)',
    'udp/baseline · udp.checksum': 'Ethernet padding counted as payload (IPv4 Total Length todo)',
    //ICMP inside an IP fragment: the checksum covers the whole reassembled message.
    'ipv4/fragment-first · icmp.checksum': 'checksum covers the reassembled message, not this fragment',
    'ipv4/fragment-last · icmp.checksum': 'checksum covers the reassembled message, not this fragment',
    //Deliberately malformed IPv4 header (IHL 4): its lengths and checksum are bogus on purpose.
    'ipv4/bogus-ihl4 · ipv4.hdrLen': 'malformed on purpose',
    'ipv4/bogus-ihl4 · ipv4.length': 'malformed on purpose',
    'ipv4/bogus-ihl4 · ipv4.checksum': 'malformed on purpose',
    //Snapped captures: the PDU length states more bytes than the frame holds.
    'vlan/goose · goose.length': 'capture truncated: Length 116, frame holds 46 bytes of GOOSE',
    'sv/baseline · sv.length': 'capture truncated: Length 1428, frame holds 309 bytes of SV',
    //802.3 frames: the length field (left out, derived from the bytes after the header) states more
    //than these trimmed fixtures hold, or the frame carries Ethernet padding after the LLC payload.
    'cdp/device-id · eth.etherType': 'fixture trimmed: 802.3 length 32, 19 bytes follow the header',
    'isis/l1-lan-hello · eth.etherType': 'fixture trimmed: 802.3 length 33, 21 bytes follow the header',
    'stp/config-bpdu · eth.etherType': 'Ethernet padding after the BPDU decodes as raw and is counted',
    //Names compressed with a pointer: left out, encode writes the name uncompressed.
    'dns/response · dns.answers[].name.raw': 'compressed name; encode writes it uncompressed',
    'mdns/query · mdns.authorities[].name.raw': 'compressed name; encode writes it uncompressed',
    'mdns/response · mdns.answers[].name.raw': 'compressed name; encode writes it uncompressed',
    'cdp/device-id · cdp.checksum': 'stored checksum 0xe2c8 is wrong: tshark reports it Bad, should be 0xa9bb, which encode computes',
    //Version 0 / IHL 4: tshark stops at the bogus IPv4 header; the bytes after it decode as PIM only by accident.
    'ipv4/bogus-ihl4 · pim.checksum': 'the "PIM" bytes are header garbage behind a bogus IPv4 header and carry no PIM checksum',
    'sctp/nonzero-padding · sctp.chunks[].padding': 'non-zero padding on purpose; left out, encode pads with zeros (RFC 9260 §3.2)',
    //Hand-constructed frames with placeholder MST CRCs. Wireshark shows siii.mst.crc32 without checking
    //it; the computed CRC-32 (destination through Phase) reproduces the real sercos3/at0-cp4-opensafety.
    'sercos3/at0 · sercos3.crc32': 'placeholder CRC 90abcdef, not the CRC-32 of the frame',
    'sercos3/mdt0 · sercos3.crc32': 'placeholder CRC 12345678, not the CRC-32 of the frame',
    //tshark: "[Client Hello Fragment]". The handshake length announces the whole 16-octet message, of
    //which this record carries the first 4; the rest would follow in later records.
    'tls/handshake-fragment · tls-handshake.handshakeLength': 'a fragment: the message is longer than this record',
    //tshark: "[TCP PDU reassembled in 1558]". The record continues in the next TCP segment, so both lengths
    //announce more than this frame carries.
    'tls/clienthello-segment · tls-handshake.length': 'the record continues in the next TCP segment',
    'tls/clienthello-segment · tls-handshake.handshakeLength': 'the record continues in the next TCP segment'
}

/**
 * autoCalculated fields no capture in the corpus verifies, each with the oracle that covers it
 * instead (a tshark checksum-status test, or a hand-checked spec). Keyed `<layer>.<schema path>`.
 */
const TSHARK_CONSTRUCTED: string = 'only CONSTRUCTED packets carry it; checked by "constructed packets dissect in tshark without malformed or error-level expert info"'

const AUTO_CALCULATED_UNVERIFIED: {[field: string]: string} = {
    'gre.checksum': 'no capture here carries one; GivenCalculated.spec "tshark finds the ICMP and GRE checksums encode calculates good" checks gre.checksum.status',
    'dns.additionals[].name.raw': TSHARK_CONSTRUCTED,
    'dns.answers[].name.raw': TSHARK_CONSTRUCTED,
    'dns.authorities[].name.raw': TSHARK_CONSTRUCTED,
    'kerberos.recordLength': TSHARK_CONSTRUCTED,
    'l2tp.offsetSize': TSHARK_CONSTRUCTED,
    'llmnr.additionals[].name.raw': TSHARK_CONSTRUCTED,
    'llmnr.answers[].name.raw': TSHARK_CONSTRUCTED,
    'llmnr.authorities[].name.raw': TSHARK_CONSTRUCTED,
    'mdns.additionals[].name.raw': TSHARK_CONSTRUCTED,
    'mdns.answers[].name.raw': TSHARK_CONSTRUCTED,
    'mdns.authorities[].name.raw': TSHARK_CONSTRUCTED,
    'nbns.additionals[].name.raw': TSHARK_CONSTRUCTED,
    'nbns.answers[].name.raw': TSHARK_CONSTRUCTED,
    'nbns.authorities[].name.raw': TSHARK_CONSTRUCTED,
    'nfs.fragmentLength': TSHARK_CONSTRUCTED,
    //No OSPFv3 capture exists; tshark has no OSPF checksum status field, so its "[correct]" verdict is
    //matched in the verbose text instead.
    'ospfv3.checksum': 'no capture; built packets are checked against tshark\'s "[correct]" verdict in OSPFv3.spec',
    'ospfv3.packetLength': 'no capture; built packets are checked against tshark\'s ospf.packet_length in OSPFv3.spec',
    'rtp.extensionHeader.length': TSHARK_CONSTRUCTED
}

/**
 * Fields that re-encode to their original value when left out without being computed from the packet
 * (so they are deliberately not autoCalculated). Keyed `<layer>.<schema path>`; each entry says why.
 */
const NOT_AUTO_CALCULATED: {[field: string]: string} = {
    //A display projection of the first octet: `message` re-emits that octet verbatim, so deleting
    //type reproduces it; type is only written when no message is given.
    'lisp.type': 'projection of the first octet of message',
    //A demux key with no encode of its own: oui + etherType write the bytes (taking them from it when
    //they are left out), and decode rebuilds it from them.
    'snap.ouiProtocol': 'projection of oui + etherType, which write the bytes',
    //iec104/i-frame-unknown-typeid: an unknown type id leaves the ASDU unparsed in `raw`, which starts at the
    //type id octet, so re-emitting raw writes these octets back. Encode computes none of them.
    'IEC104_I_Frame.messageTypeId': 'rewritten by the unparsed ASDU (raw) of an unknown type id',
    'IEC104_I_Frame.causeOfTransmission': 'rewritten by the unparsed ASDU (raw) of an unknown type id',
    'IEC104_I_Frame.asduAddressField': 'rewritten by the unparsed ASDU (raw) of an unknown type id',
    //Defaults by message type, not values computed from the packet: a Membership Query left without it
    //waits 100 (10 s, the Query Response Interval default); a Request left without its header remainder
    //gets the default one (X=1, Sequence Number 1, Service Code 0).
    'igmp.maxRespCode': 'the default of a Membership Query (100), not computed',
    'dccp.headerOptions': 'the default remainder of a Request, not computed'
}

/**
 * Corpus cases where an explicit zero legitimately re-encodes to the captured bytes: another field
 * rewrites the octets it was written to. Keyed `<packet> · <field>`; each entry says why.
 */
const EXPLICIT_ZERO_EXCEPTIONS: {[packetField: string]: string} = {
    //The unparsed ASDU (raw) of an unknown type id starts at the type id octet, so it writes the
    //captured object count back over the given one.
    'iec104/i-frame-unknown-typeid · IEC104_I_Frame.numberOfObject': 'rewritten by the unparsed ASDU (raw) of an unknown type id'
}

/**
 * How to put an n-byte value into each byteAlignment field, on a well-formed base packet. Every
 * annotated field must have an entry (asserted below).
 */
const ALIGNMENT_CASES: {[field: string]: {fixture: string, layer: string, set: (data: any, bytes: number) => void}} = {
    'ipv4.options': {fixture: 'icmp/echo-request', layer: 'ipv4', set: (data: any, bytes: number): void => {
        data.options = '01'.repeat(bytes)
    }},
    'tcp.options': {fixture: 'http/get', layer: 'tcp', set: (data: any, bytes: number): void => {
        data.options = Array.from({length: bytes}, (): object => ({option: 'NOP'}))
    }},
    'stun.attributes[].value': {fixture: 'stun/binding-request', layer: 'stun', set: (data: any, bytes: number): void => {
        data.attributes = [{type: 0x8022, value: 'ab'.repeat(bytes)}]
    }},
    'iscsi.dataSegment': {fixture: 'iscsi/login-request', layer: 'iscsi', set: (data: any, bytes: number): void => {
        data.dataSegment = 'ab'.repeat(bytes)
    }}
}

test('annotation keywords are well-typed and never combine readOnly with autoCalculated', (): void => {
    for (const {id, schemaPath, node} of annotated('readOnly')) {
        assert.strictEqual(node.readOnly, true, `${id}.${schemaPath} readOnly must be true`)
        assert.ok(!node.autoCalculated, `${id}.${schemaPath} cannot be both readOnly and autoCalculated`)
    }
    for (const {id, schemaPath, node} of annotated('autoCalculated')) assert.strictEqual(node.autoCalculated, true, `${id}.${schemaPath} autoCalculated must be true`)
    for (const {id, schemaPath, node} of annotated('byteAlignment')) {
        assert.ok(Number.isInteger(node.byteAlignment) && node.byteAlignment > 1, `${id}.${schemaPath} byteAlignment must be an integer > 1`)
    }
})

test('every object node in every schema declares properties (form generators recurse into them)', (): void => {
    const missing: string[] = []
    for (const [id, root] of Object.entries(SCHEMAS)) {
        const walk: (node: any, schemaPath: string) => void = (node: any, schemaPath: string): void => {
            if (!node || typeof node !== 'object') return
            if (schemaPath && node.type === 'object' && !node.properties) missing.push(`${id}${schemaPath}`)
            for (const [key, child] of Object.entries(node.properties ? node.properties : {})) walk(child, `${schemaPath}.${key}`)
            if (node.items && !Array.isArray(node.items)) walk(node.items, `${schemaPath}[]`)
            if (Array.isArray(node.items)) node.items.forEach((item: any, i: number): void => walk(item, `${schemaPath}[${i}]`))
            for (const keyword of ['anyOf', 'oneOf', 'allOf']) if (Array.isArray(node[keyword])) node[keyword].forEach((branch: any, i: number): void => walk(branch, `${schemaPath}<${i}>`))
            if (node.additionalProperties && typeof node.additionalProperties === 'object') walk(node.additionalProperties, `${schemaPath}{*}`)
        }
        walk(root, '')
    }
    assert.deepStrictEqual(missing, [], `object schema nodes without properties:\n  ${missing.join('\n  ')}`)
})

test('readOnly: mutating or deleting a readOnly field never changes the encoded bytes', async (): Promise<void> => {
    const failures: string[] = []
    const exercised: Set<string> = new Set()
    let checks: number = 0
    for (const packet of await corpus()) {
        for (let i: number = 0; i < packet.layers.length; i++) {
            const root: any = SCHEMAS[packet.layers[i].id]
            for (const node of dataNodes(root, packet.layers[i].data, root, [], '', false)) {
                const ownReadOnly: boolean = !!(node.schema && node.schema.readOnly)
                if (!ownReadOnly && !node.underReadOnly) continue
                const field: string = `${packet.layers[i].id}.${node.schemaPath}`
                const variants: unknown[] = []
                //Deleting the field is only checked at the annotated node itself (its descendants
                //are covered by mutation).
                if (ownReadOnly) variants.push(undefined)
                const changed: unknown = mutated(node.value, node.schema)
                if (changed !== undefined) variants.push(changed)
                for (const variant of variants) {
                    const layers: Layers = clone(packet.layers)
                    setPath(layers[i].data, node.path, variant)
                    let hex: string
                    try {
                        hex = await encodeHex(layers)
                    } catch (e) {
                        hex = `encode threw: ${(e as Error).message}`
                    }
                    checks++
                    if (hex !== packet.hex) failures.push(`${packet.name} · ${field} = ${JSON.stringify(variant)}`)
                }
                if (ownReadOnly) exercised.add(field)
            }
        }
    }
    const unexercised: string[] = annotated('readOnly').map((a: {id: string, schemaPath: string}): string => `${a.id}.${a.schemaPath}`).filter((field: string): boolean => !exercised.has(field))
    assert.ok(checks > 300, `expected many readOnly checks, only ran ${checks}`)
    assert.deepStrictEqual(failures, [], `readOnly field(s) changed the encoded bytes:\n  ${failures.join('\n  ')}`)
    assert.deepStrictEqual(unexercised, [], `readOnly field(s) present in no well-formed packet — add a fixture or a CONSTRUCTED packet:\n  ${unexercised.join('\n  ')}`)
})

test('autoCalculated: deleting the field re-encodes to bytes that re-decode to a computed value', async (): Promise<void> => {
    const failures: string[] = []
    const exercised: Set<string> = new Set()
    for (const packet of await corpus()) {
        for (let i: number = 0; i < packet.layers.length; i++) {
            const id: string = packet.layers[i].id
            const root: any = SCHEMAS[id]
            for (const node of dataNodes(root, packet.layers[i].data, root, [], '', false)) {
                if (!node.schema || !node.schema.autoCalculated) continue
                if (node.value === null || typeof node.value === 'object') continue
                const field: string = `${id}.${node.schemaPath}`
                //A field whose real value equals the default (an empty count, a zero length) cannot
                //tell "computed" from "defaulted" — inconclusive here, exercised by another packet.
                const fallback: unknown = schemaDefault(node.value, node.schema)
                if (node.value === fallback) continue
                if (nothingToInferFrom(packet.layers, i, field)) continue
                const exception: string | undefined = AUTO_CALCULATED_EXCEPTIONS[`${packet.name} · ${field}`]
                const layers: Layers = clone(packet.layers)
                setPath(layers[i].data, node.path, undefined)
                //Computing the field can change this layer's size (a DNS name no longer compressed): let encode
                //compute the outer layers' lengths and checksums too, or the packet would cut this layer short
                //and decode would leave it to raw.
                for (let j: number = 0; j < i; j++) {
                    for (const [name, property] of Object.entries((SCHEMAS[layers[j].id]?.properties || {}) as Record<string, any>)) if (property.autoCalculated) delete layers[j].data[name]
                }
                let redecoded: unknown
                try {
                    const layer: CodecEncodeInput | undefined = (await decodeLayers((await codec.encode(layers)).packet))[i]
                    redecoded = layer && layer.id === id ? getPath(layer.data, node.path) : undefined
                } catch (e) {
                    redecoded = undefined
                }
                const computed: boolean = redecoded !== undefined && redecoded !== null && redecoded !== fallback
                if (computed) exercised.add(field)
                else if (!exception) failures.push(`${packet.name} · ${field}: ${JSON.stringify(node.value)} → ${JSON.stringify(redecoded)}`)
            }
        }
    }
    const unexercised: string[] = annotated('autoCalculated').map((a: {id: string, schemaPath: string}): string => `${a.id}.${a.schemaPath}`).filter((field: string): boolean => !exercised.has(field))
    assert.deepStrictEqual(failures, [], `autoCalculated field(s) not computed when left out:\n  ${failures.join('\n  ')}`)
    assert.deepStrictEqual(unexercised, [], `autoCalculated field(s) never conclusively exercised — add a fixture or a CONSTRUCTED packet:\n  ${unexercised.join('\n  ')}`)
})

// Demux fields encode infers from the next layer when they are left out (Codec #INFERRED_NAMESPACES).
const INFERRED_DEMUX_FIELDS: Set<string> = new Set([
    'eth.etherType', 'vlan.etherType', 'hsr.etherType', 'snap.etherType', 'gre.protocolType', 'geneve.protocolType',
    'ipv4.protocol', 'ipv6.nxt', 'ipv6-hopopt.nxt', 'ah.nxt'
])

// True when a left-out inferred demux field has nothing to be inferred from: no next layer, or one that
// field does not route to (e.g. raw). It then stays 0 ('Not Found'), so deleting it cannot reproduce
// the packet. An EtherType followed by LLC is not skipped: encode derives the 802.3 length.
function nothingToInferFrom(layers: Layers, i: number, field: string): boolean {
    if (!INFERRED_DEMUX_FIELDS.has(field)) return false
    const next: CodecEncodeInput | undefined = layers[i + 1]
    if (!next) return true
    if (next.id === 'llc' && field.endsWith('.etherType')) return false
    const discriminator: {field: string, value: string | number} | null = codec.childDiscriminator(layers[i].id, next.id)
    return !discriminator || `${layers[i].id}.${discriminator.field}` !== field
}

// The all-zero value of a scalar field: 0, or a hex string of zeros of the same length.
function zeroOf(value: unknown, schema: any): unknown {
    if (typeof value === 'number') return 0
    if (typeof value === 'string' && schema && schema.contentEncoding === 'hex') return '0'.repeat(value.length)
    return undefined
}

test('autoCalculated: deleting the field reproduces the bytes of a real capture', async (): Promise<void> => {
    const failures: string[] = []
    const verified: Set<string> = new Set()
    for (const packet of await corpus()) {
        //A constructed packet was itself produced by the encoder, so recomputing a field on it proves
        //nothing about the algorithm; only captures are an independent oracle.
        if (packet.name.startsWith('constructed: ')) continue
        for (let i: number = 0; i < packet.layers.length; i++) {
            const id: string = packet.layers[i].id
            const root: any = SCHEMAS[id]
            for (const node of dataNodes(root, packet.layers[i].data, root, [], '', false)) {
                if (!node.schema || !node.schema.autoCalculated) continue
                if (node.value === null || typeof node.value === 'object') continue
                const field: string = `${id}.${node.schemaPath}`
                if (AUTO_CALCULATED_BYTE_EXCEPTIONS[`${packet.name} · ${field}`] || nothingToInferFrom(packet.layers, i, field)) continue
                const layers: Layers = clone(packet.layers)
                setPath(layers[i].data, node.path, undefined)
                let hex: string
                try {
                    hex = await encodeHex(layers)
                } catch (e) {
                    hex = `encode threw: ${(e as Error).message}`
                }
                if (hex !== packet.hex) failures.push(`${packet.name} · ${field}`)
                else verified.add(field)
            }
        }
    }
    const unverified: string[] = annotated('autoCalculated').map((a: {id: string, schemaPath: string}): string => `${a.id}.${a.schemaPath}`)
        .filter((field: string): boolean => !verified.has(field) && !AUTO_CALCULATED_UNVERIFIED[field]).sort()
    const stale: string[] = Object.keys(AUTO_CALCULATED_UNVERIFIED).filter((field: string): boolean => verified.has(field)).sort()
    assert.deepStrictEqual(failures, [], `deleting an autoCalculated field did not reproduce the captured bytes:\n  ${failures.join('\n  ')}`)
    assert.deepStrictEqual(unverified, [], `autoCalculated field(s) no capture verifies — add a real fixture, or list the field in AUTO_CALCULATED_UNVERIFIED with the oracle that covers it:\n  ${unverified.join('\n  ')}`)
    assert.deepStrictEqual(stale, [], `AUTO_CALCULATED_UNVERIFIED entries a capture now verifies — remove them:\n  ${stale.join('\n  ')}`)
})

test('autoCalculated: an explicit value, zero included, is written as given', async (): Promise<void> => {
    const failures: string[] = []
    const exercised: Set<string> = new Set()
    const excepted: Set<string> = new Set()
    //Fields seen only with a value that has no zero to try (an enum string) or that is zero already
    //(e.g. AVP padding): nothing to probe, so they are not required to be exercised.
    const probeable: Set<string> = new Set()
    for (const packet of await corpus()) {
        for (let i: number = 0; i < packet.layers.length; i++) {
            const id: string = packet.layers[i].id
            const root: any = SCHEMAS[id]
            for (const node of dataNodes(root, packet.layers[i].data, root, [], '', false)) {
                if (!node.schema || !node.schema.autoCalculated) continue
                const zero: unknown = zeroOf(node.value, node.schema)
                if (zero === undefined || node.value === zero) continue
                const field: string = `${id}.${node.schemaPath}`
                probeable.add(field)
                const layers: Layers = clone(packet.layers)
                setPath(layers[i].data, node.path, zero)
                //Checked on the bytes, not by re-decoding: a zero length legitimately changes how the
                //rest re-decodes, and where a length positions what follows (decode walks by it, e.g.
                //QUIC connection IDs, S7comm data, Diameter AVPs) it legitimately reshapes the packet.
                //Unchanged bytes are the failure: the zero was taken as "compute".
                let hex: string
                try {
                    hex = await encodeHex(layers)
                } catch (e) {
                    failures.push(`${packet.name} · ${field}: encode threw: ${(e as Error).message}`)
                    continue
                }
                if (hex !== packet.hex) exercised.add(field)
                else if (EXPLICIT_ZERO_EXCEPTIONS[`${packet.name} · ${field}`]) excepted.add(`${packet.name} · ${field}`)
                else failures.push(`${packet.name} · ${field}: explicit ${JSON.stringify(zero)} was recomputed`)
            }
        }
    }
    const seen: Set<string> = new Set()
    for (const packet of await corpus()) {
        for (const layer of packet.layers) {
            const root: any = SCHEMAS[layer.id]
            for (const node of dataNodes(root, layer.data, root, [], '', false)) if (node.schema && node.schema.autoCalculated) seen.add(`${layer.id}.${node.schemaPath}`)
        }
    }
    const unexercised: string[] = annotated('autoCalculated').map((a: {id: string, schemaPath: string}): string => `${a.id}.${a.schemaPath}`)
        .filter((field: string): boolean => !exercised.has(field) && (probeable.has(field) || !seen.has(field))).sort()
    const stale: string[] = Object.keys(EXPLICIT_ZERO_EXCEPTIONS).filter((packetField: string): boolean => !excepted.has(packetField)).sort()
    assert.deepStrictEqual(failures, [], `explicit zero not written as given:\n  ${failures.join('\n  ')}`)
    assert.deepStrictEqual(unexercised, [], `autoCalculated field(s) whose explicit zero no well-formed packet checks:\n  ${unexercised.join('\n  ')}`)
    assert.deepStrictEqual(stale, [], `EXPLICIT_ZERO_EXCEPTIONS entries whose zero now changes the bytes — remove them:\n  ${stale.join('\n  ')}`)
})

test('a field encode computes when it is left out is annotated autoCalculated', async (): Promise<void> => {
    const missing: Set<string> = new Set()
    for (const packet of await corpus()) {
        for (let i: number = 0; i < packet.layers.length; i++) {
            const id: string = packet.layers[i].id
            const root: any = SCHEMAS[id]
            for (const node of dataNodes(root, packet.layers[i].data, root, [], '', false)) {
                if (!node.schema || node.schema.autoCalculated || node.schema.readOnly || node.underReadOnly) continue
                if (node.schema.default !== undefined || node.schema.const !== undefined) continue
                const zero: unknown = zeroOf(node.value, node.schema)
                if (zero === undefined || node.value === zero) continue
                const field: string = `${id}.${node.schemaPath}`
                if (NOT_AUTO_CALCULATED[field]) continue
                const layers: Layers = clone(packet.layers)
                setPath(layers[i].data, node.path, undefined)
                try {
                    const layer: CodecEncodeInput | undefined = (await decodeLayers((await codec.encode(layers)).packet))[i]
                    if (layer && layer.id === id && getPath(layer.data, node.path) === node.value) missing.add(field)
                } catch (e) {
                    //An omitted field that makes encode throw is not computed.
                }
            }
        }
    }
    assert.deepStrictEqual([...missing].sort(), [], `field(s) computed when left out but not annotated autoCalculated:\n  ${[...missing].sort().join('\n  ')}`)
})

test('constructed packets dissect in tshark without malformed or error-level expert info', {skip: !tsharkAvailable() && 'tshark not available'}, async (): Promise<void> => {
    //The fields only CONSTRUCTED packets exercise (AUTO_CALCULATED_UNVERIFIED) rely on this: the
    //lengths encode derives must describe the bytes the way an independent dissector reads them.
    const packets: {name: string, buffer: Buffer}[] = []
    for (const constructed of CONSTRUCTED) packets.push({name: constructed.name, buffer: await constructed.build()})
    const rows: {[field: string]: string[]}[] = tsharkFields(packets.map((packet: {name: string, buffer: Buffer}): Buffer => packet.buffer), ['_ws.malformed', '_ws.expert.severity', '_ws.expert.message', 'frame.protocols'])
    const problems: string[] = []
    rows.forEach((row: {[field: string]: string[]}, i: number): void => {
        //Expert severity 8388608 is PI_ERROR.
        const errors: string[] = row['_ws.expert.message'].filter((message: string, k: number): boolean => row['_ws.expert.severity'][k] === '8388608')
        if (row['_ws.malformed'].length || errors.length) problems.push(`${packets[i].name} (${row['frame.protocols'].join(',')}): ${errors.join('; ') || 'malformed'}`)
    })
    assert.deepStrictEqual(problems, [], `tshark reports problems in constructed packets:\n  ${problems.join('\n  ')}`)
})

test('byteAlignment: a value of any length occupies a multiple of N bytes on the wire', async (): Promise<void> => {
    for (const {id, schemaPath, node} of annotated('byteAlignment')) {
        const field: string = `${id}.${schemaPath}`
        const alignment: number = node.byteAlignment
        const alignmentCase: {fixture: string, layer: string, set: (data: any, bytes: number) => void} | undefined = ALIGNMENT_CASES[field]
        assert.ok(alignmentCase, `no ALIGNMENT_CASES entry for byteAlignment field ${field}`)
        const base: Layers = await fixtureLayers(alignmentCase!.fixture)
        const index: number = base.findIndex((layer: CodecEncodeInput): boolean => layer.id === alignmentCase!.layer)
        assert.ok(index >= 0, `${alignmentCase!.fixture} has no '${alignmentCase!.layer}' layer`)
        const encodedLength: (bytes: number) => Promise<number> = async (bytes: number): Promise<number> => {
            const layers: Layers = clone(base)
            alignmentCase!.set(layers[index].data, bytes)
            return (await codec.encode(withoutAutoCalculated(layers))).packet.length
        }
        const empty: number = await encodedLength(0)
        for (let bytes: number = 1; bytes <= alignment + 1; bytes++) {
            const area: number = (await encodedLength(bytes)) - empty
            assert.ok(area >= bytes && area < bytes + alignment && area % alignment === 0, `${field}: a ${bytes}-byte value occupies ${area} bytes, expected the next multiple of ${alignment}`)
        }
    }
})
