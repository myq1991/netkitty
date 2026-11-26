import {test} from 'node:test'
import assert from 'node:assert'
import {execFileSync} from 'node:child_process'
import {writeFileSync, mkdtempSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {tsharkAvailable} from '../../lib/Tshark'

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

// tshark's verbose dissection of one Ethernet frame. OSPF has no checksum status field: the verdict is
// only in the text of the checksum line ("[correct]" / "[incorrect, should be …]").
function tsharkVerbose(packet: Buffer): string {
    const globalHeader: Buffer = Buffer.alloc(24)
    globalHeader.writeUInt32LE(0xA1B2C3D4, 0)
    globalHeader.writeUInt16LE(2, 4)
    globalHeader.writeUInt16LE(4, 6)
    globalHeader.writeUInt32LE(65535, 16)
    globalHeader.writeUInt32LE(1, 20)
    const recordHeader: Buffer = Buffer.alloc(16)
    recordHeader.writeUInt32LE(packet.length, 8)
    recordHeader.writeUInt32LE(packet.length, 12)
    const dir: string = mkdtempSync(path.join(tmpdir(), 'nk-tshark-'))
    const file: string = path.join(dir, 'p.pcap')
    try {
        writeFileSync(file, Buffer.concat([globalHeader, recordHeader, packet]))
        return execFileSync('tshark', ['-r', file, '-V'], {maxBuffer: 32 * 1024 * 1024}).toString()
    } finally {
        rmSync(dir, {recursive: true, force: true})
    }
}

// OSPFv2 Hello (RFC 2328) over IP protocol 89 — the 24-byte common header + the structured Hello body.
test('OSPFv2 Hello: common header + Hello body + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('ospf/hello').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'ospf'])
    const ospf: any = Layer(decoded, 'ospf').data
    assert.strictEqual(ospf.version, 2, 'OSPFv2')
    assert.strictEqual(ospf.type, 1, 'Hello')
    assert.strictEqual(ospf.routerId, '1.1.1.1')
    assert.strictEqual(ospf.areaId, '0.0.0.0')
    assert.strictEqual(ospf.auType, 0, 'null authentication')
    assert.strictEqual(ospf.hello.networkMask, '255.255.255.0')
    assert.strictEqual(ospf.hello.helloInterval, 10)
    assert.strictEqual(ospf.hello.routerDeadInterval, 40)
    assert.deepStrictEqual(ospf.hello.neighbors, ['2.2.2.2'])
})

// A non-Hello OSPF type (Database Description, type 2) keeps its body verbatim (rawBody) — the codec
// does not sub-decode the DD/LSR/LSU/LSAck bodies but round-trips them byte-for-byte.
test('OSPF non-Hello type keeps its body as rawBody (byte-perfect)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:05', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.5', protocol: 89, ttl: 1}},
        {id: 'ospf', data: {
            version: 2, type: 2, packetLength: 32, routerId: '1.1.1.1', areaId: '0.0.0.0',
            checksum: 0xf010, auType: 0, auth: '0000000000000000', rawBody: '05dc0207000003e8'
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'ospf'])
    const ospf: any = Layer(decoded, 'ospf').data
    assert.strictEqual(ospf.type, 2, 'Database Description')
    assert.strictEqual(ospf.rawBody, '05dc0207000003e8', 'DD body preserved verbatim')
    assert.ok(!ospf.hello || ospf.hello.networkMask === undefined, 'Hello body not decoded for a non-Hello type')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// Crafting: a Hello with two neighbors — the neighbor list is bounded by the OSPF packet length.
test('OSPF faithfully encodes a crafted Hello with multiple neighbors', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:05', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.5', protocol: 89, ttl: 1}},
        {id: 'ospf', data: {
            version: 2, type: 1, packetLength: 52, routerId: '3.3.3.3', areaId: '0.0.0.1',
            auType: 0, auth: '0000000000000000',
            hello: {networkMask: '255.255.255.0', helloInterval: 10, options: 2, routerPriority: 1,
                routerDeadInterval: 40, designatedRouter: '192.168.1.1', backupDesignatedRouter: '0.0.0.0',
                neighbors: ['4.4.4.4', '5.5.5.5']}
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    const ospf: any = Layer(decoded, 'ospf').data
    assert.strictEqual(ospf.routerId, '3.3.3.3')
    assert.deepStrictEqual(ospf.hello.neighbors, ['4.4.4.4', '5.5.5.5'])
    assert.strictEqual(ospf.hello.designatedRouter, '192.168.1.1')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// A real OSPF Hello is 48 bytes and rides below the 60-byte minimum Ethernet frame, so on the wire it is
// padded. The neighbor list is bounded by the OSPF packet length, so the padding must route to a raw
// layer (not become bogus neighbors) and the whole frame must round-trip byte-for-byte.
test('OSPF Hello with trailing Ethernet padding: padding routes to raw, not bogus neighbors', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:05', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.5', protocol: 89, ttl: 1}},
        {id: 'ospf', data: {
            version: 2, type: 1, packetLength: 48, routerId: '1.1.1.1', areaId: '0.0.0.0',
            checksum: 0xf694, auType: 0, auth: '0000000000000000',
            hello: {networkMask: '255.255.255.0', helloInterval: 10, options: 2, routerPriority: 1,
                routerDeadInterval: 40, designatedRouter: '0.0.0.0', backupDesignatedRouter: '0.0.0.0',
                neighbors: ['2.2.2.2']}
        }},
        {id: 'raw', data: {data: 'aaaaaaaaaaaaaaaa'}} // 8 bytes of trailing L2 padding
    ])
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'ospf', 'raw'])
    const ospf: any = Layer(decoded, 'ospf').data
    assert.deepStrictEqual(ospf.hello.neighbors, ['2.2.2.2'], 'exactly one neighbor — padding not absorbed')
})

test('OSPF truncated mid-body: decode survives without throwing', async (): Promise<void> => {
    const full: Buffer = LoadPacket('ospf/hello').buffer
    await AssertDecodeSurvives(full.subarray(0, 40))
})

// Left out, Packet Length is the bytes written and the checksum covers the packet except the 64-bit
// Authentication field; with cryptographic authentication (AuType 2) the checksum is 0 (RFC 2328 §D.4.3).
// Each capture — a Hello, a Database Description and an MD5-authenticated Hello — reproduces its bytes.
test('OSPF Packet Length and checksum: computed when left out', async (): Promise<void> => {
    for (const name of ['ospf/hello', 'ospf/db-description', 'ospf/md5-hello']) {
        const layers: CodecEncodeInput[] = await fixtureLayers(name)
        delete (layers[2].data as any).packetLength
        delete (layers[2].data as any).checksum
        assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), LoadPacket(name).hex, `${name}: left out, both are computed`)
    }
    const md5: any = Layer(await codec.decode(LoadPacket('ospf/md5-hello').buffer), 'ospf').data
    assert.strictEqual(md5.auType, 2, 'cryptographic authentication')
    assert.strictEqual(md5.checksum, 0, 'not calculated with AuType 2')
})

test('OSPF writes an explicit 0 Packet Length and checksum as given', async (): Promise<void> => {
    const capture: Buffer = LoadPacket('ospf/db-description').buffer
    const layers: CodecEncodeInput[] = await fixtureLayers('ospf/db-description')
    ;(layers[2].data as any).packetLength = 0
    ;(layers[2].data as any).checksum = 0
    const packet: Buffer = (await codec.encode(layers)).packet
    assert.strictEqual(packet.readUInt16BE(34 + 2), 0, 'Packet Length 0 on the wire')
    assert.strictEqual(packet.readUInt16BE(34 + 12), 0, 'checksum 0 on the wire')
    assert.strictEqual(packet.length, capture.length, 'the body is still written in full')
})

// Independent oracle for the exclusion of the Authentication field: a Hello with simple password
// authentication (AuType 1, non-zero Authentication), built with Packet Length and checksum left out.
test('OSPF Hello with a simple password built with the checksum left out is correct to tshark', {skip: !tsharkAvailable() && 'tshark not installed'}, async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:05', smac: '00:00:00:00:00:01', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.5', protocol: 89, ttl: 1}},
        {id: 'ospf', data: {
            version: 2, type: 1, routerId: '1.1.1.1', areaId: '0.0.0.0', auType: 1, auth: '7365637265743132', // "secret12"
            hello: {networkMask: '255.255.255.0', helloInterval: 10, options: 2, routerPriority: 1,
                routerDeadInterval: 40, designatedRouter: '192.168.1.1', backupDesignatedRouter: '0.0.0.0',
                neighbors: ['2.2.2.2']}
        }}
    ])
    const ospf: any = Layer(await codec.decode(packet), 'ospf').data
    assert.strictEqual(ospf.packetLength, 48, 'Packet Length = 24-byte header + 24-byte Hello')
    const checksum: string = ospf.checksum.toString(16).padStart(4, '0')
    assert.match(tsharkVerbose(packet), new RegExp(`Checksum: 0x${checksum} \\[correct\\]`), 'tshark: checksum correct')
})
