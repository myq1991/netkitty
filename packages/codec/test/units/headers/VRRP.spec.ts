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

// tshark's VRRP checksum status ('1' Good) for one Ethernet frame, read with the given `-o` preferences.
function tsharkChecksumStatus(packet: Buffer, prefs: string[]): string {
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
        const args: string[] = ['-r', file, ...prefs.flatMap((pref: string): string[] => ['-o', pref]), '-T', 'fields', '-e', 'vrrp.checksum.status']
        return execFileSync('tshark', args).toString().trim()
    } finally {
        rmSync(dir, {recursive: true, force: true})
    }
}

// VRRP v2 Advertisement (RFC 3768) over IP protocol 112 — the fixed 8-byte header + virtual IP list.
test('VRRP v2 Advertisement: header + address list + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('vrrp/advert-v2').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'vrrp'])
    const vrrp: any = Layer(decoded, 'vrrp').data
    assert.strictEqual(vrrp.version, 2, 'VRRP v2')
    assert.strictEqual(vrrp.type, 1, 'Advertisement')
    assert.strictEqual(vrrp.vrid, 1)
    assert.strictEqual(vrrp.priority, 100)
    assert.strictEqual(vrrp.count, 1)
    assert.strictEqual(vrrp.authType, 0)
    assert.strictEqual(vrrp.adverInt, 1, 'v2 advertisement interval in whole seconds')
    assert.deepStrictEqual(vrrp.addresses, ['192.168.1.1'])
})

// Crafting: build a v3 Advertisement (RFC 5798) — bytes 4-5 are the reserved nibble + 12-bit Max
// Advertisement Interval (centiseconds), and there is no v2 auth data. Confirm the version-specific
// fields write the right bytes and the frame round-trips.
test('VRRP v3 Advertisement round-trips (version-specific bytes 4-5 = Max Adver Int)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:12', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.18', protocol: 112, ttl: 255}},
        {id: 'vrrp', data: {
            version: 3, type: 1, vrid: 5, priority: 200, count: 2,
            rsvd: 0, maxAdverInt: 100, checksum: 0x1234,
            addresses: ['10.0.0.1', '10.0.0.2']
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'vrrp'])
    const vrrp: any = Layer(decoded, 'vrrp').data
    assert.strictEqual(vrrp.version, 3, 'VRRP v3')
    assert.strictEqual(vrrp.maxAdverInt, 100, 'Max Adver Int (centiseconds)')
    assert.strictEqual(vrrp.count, 2)
    assert.deepStrictEqual(vrrp.addresses, ['10.0.0.1', '10.0.0.2'])
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// v2 with Auth Type 1 (Simple Text Password) carries 8 trailing bytes of authentication data after the
// address list — kept verbatim.
test('VRRP v2 with Simple Text Password auth data round-trips (auth data verbatim)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:12', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.18', protocol: 112, ttl: 255}},
        {id: 'vrrp', data: {
            version: 2, type: 1, vrid: 1, priority: 100, count: 1,
            authType: 1, adverInt: 1,
            addresses: ['192.168.1.1'], authData: '7061737377643132' // "passwd12"
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    const vrrp: any = Layer(decoded, 'vrrp').data
    assert.strictEqual(vrrp.authType, 1)
    assert.strictEqual(vrrp.authData, '7061737377643132', 'auth data preserved verbatim')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// A malformed / future VRRP version (not 2 or 3) must still round-trip byte-for-byte: bytes 4-5 have no
// v2/v3 owner, so they are captured verbatim (decode never fails + malformed lossless round-trip).
test('VRRP unknown version preserves bytes 4-5 verbatim (malformed lossless round-trip)', async (): Promise<void> => {
    // version nibble 5, type 1, vrid 1, prio 100, bytes4-5 = aabb, checksum b952, addr 192.168.1.1
    const frame: Buffer = Buffer.from('00000000000000000000000008004500002096aa4000ff7085af7f000001e000001251016401aabbb952c0a80101', 'hex')
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(frame)
    const vrrp: any = Layer(decoded, 'vrrp').data
    assert.strictEqual(vrrp.version, 5, 'unknown version decoded best-effort')
    assert.strictEqual(vrrp.reserved45, 'aabb', 'bytes 4-5 preserved verbatim for an unknown version')
})

test('VRRP truncated mid-address-list: decode survives without throwing', async (): Promise<void> => {
    const full: Buffer = LoadPacket('vrrp/advert-v2').buffer
    await AssertDecodeSurvives(full.subarray(0, 40))
})

// Left out, the checksum is computed (v2: over the message; the capture reproduces 0xb952); given, it is
// written as given, 0 included.
test('VRRP checksum: computed when left out, written as given otherwise', async (): Promise<void> => {
    const capture: Buffer = LoadPacket('vrrp/advert-v2').buffer
    const layers: () => Promise<CodecEncodeInput[]> = async (): Promise<CodecEncodeInput[]> => (await codec.decode(capture)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
    const leftOut: CodecEncodeInput[] = await layers()
    delete (leftOut[2].data as any).checksum
    assert.strictEqual((await codec.encode(leftOut)).packet.toString('hex'), capture.toString('hex'), 'left out, 0xb952 is computed')
    const zero: CodecEncodeInput[] = await layers()
    ;(zero[2].data as any).checksum = 0
    const packet: Buffer = (await codec.encode(zero)).packet
    assert.strictEqual(packet.readUInt16BE(34 + 6), 0, 'explicit 0 is written as 0')
    assert.strictEqual(packet.length, capture.length)
})

test('VRRP version, type and v2 Adver Int default to 2, 1 and 1 when left out', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:12', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.18', protocol: 112, ttl: 255}},
        {id: 'vrrp', data: {vrid: 1, priority: 100, count: 1, authType: 0, addresses: ['192.168.1.1']}}
    ])
    const vrrp: any = Layer(await codec.decode(packet), 'vrrp').data
    assert.strictEqual(vrrp.version, 2)
    assert.strictEqual(vrrp.type, 1, 'Advertisement')
    assert.strictEqual(vrrp.adverInt, 1)
})

// Independent oracle for the cases no capture has: v3 adds the IPv4 or IPv6 pseudo-header (protocol 112),
// v2 with authentication data covers it too. Built with the checksum left out, each is valid to tshark.
// For v3 over IPv4 tshark must be told to include the pseudo-header (RFC 5798); its default follows the
// implementations that leave it out.
test('VRRP v3 over IPv4 and IPv6, and v2 with auth data, built with the checksum left out are valid to tshark', {skip: !tsharkAvailable() && 'tshark not installed'}, async (): Promise<void> => {
    const v3ipv4: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:12', smac: '00:00:5e:00:01:05', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.18', protocol: 112, ttl: 255}},
        {id: 'vrrp', data: {version: 3, type: 1, vrid: 5, priority: 200, count: 2, rsvd: 0, maxAdverInt: 100, addresses: ['10.0.0.1', '10.0.0.2']}}
    ])
    //This codec models IPv4 addresses only, so the IPv6 advertisement carries none (Count 0).
    const v3ipv6: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '33:33:00:00:00:12', smac: '00:00:5e:00:02:05', etherType: '86dd'}},
        {id: 'ipv6', data: {sip: 'fe80::1', dip: 'ff02::12', nxt: 112, hllm: 255}},
        {id: 'vrrp', data: {version: 3, type: 1, vrid: 5, priority: 200, count: 0, rsvd: 0, maxAdverInt: 100, addresses: []}}
    ])
    const v2auth: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:12', smac: '00:00:5e:00:01:01', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.18', protocol: 112, ttl: 255}},
        {id: 'vrrp', data: {version: 2, type: 1, vrid: 1, priority: 100, count: 1, authType: 1, adverInt: 1, addresses: ['192.168.1.1'], authData: '7061737377643132'}}
    ])
    assert.deepStrictEqual({
        'v3 over IPv4': tsharkChecksumStatus(v3ipv4.packet, ['vrrp.v3_checksum_as_in_v2:FALSE']),
        'v3 over IPv6': tsharkChecksumStatus(v3ipv6.packet, []),
        'v2 with auth data': tsharkChecksumStatus(v2auth.packet, [])
    }, {'v3 over IPv4': '1', 'v3 over IPv6': '1', 'v2 with auth data': '1'}, 'tshark checksum status Good')
})
