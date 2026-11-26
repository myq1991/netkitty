import {test} from 'node:test'
import assert from 'node:assert'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'
import {codec} from '../lib/RoundTrip'

// Corpus-wide invariant: decode → encode must reproduce the original bytes for EVERY
// packet fixture, well-formed or malformed. Malformed frames whose internal structure the
// codec cannot parse (e.g. sv/baseline, vlan/goose) are held to the same standard via the
// raw-fallback (unparsed regions are preserved as a visible `raw` field and re-emitted).
test('every packet fixture survives a byte-perfect decode→encode round-trip', async (): Promise<void> => {
    const names: string[] = AllPacketFixtureNames()
    assert.ok(names.length > 0, 'expected at least one packet fixture')
    const mismatches: string[] = []
    for (const name of names) {
        const original: Buffer = LoadPacket(name).buffer
        const encoded = await codec.encode(await codec.decode(original))
        if (encoded.packet.toString('hex') !== original.toString('hex')) {
            mismatches.push(`${name} (orig ${original.length}B, encoded ${encoded.packet.length}B)`)
        }
    }
    assert.deepStrictEqual(mismatches, [], `these fixtures did not round-trip byte-for-byte:\n  ${mismatches.join('\n  ')}`)
})

// Bytes after the last header (Ethernet padding, a trailer, junk) are not part of any header and must
// survive whole: a header that reads past its own end swallows them and re-encode loses or rewrites
// them. Append a tail to every fixture and require the round-trip to stay byte-perfect.
const TRAILING_KNOWN_BROKEN: string[] = [
    //IPv4 does not bound its payload by Total Length: snap/ipv4 has length 20 (no payload), so the
    //tail decodes as a 4-byte truncated TCP header that re-encodes as a full 20-byte one.
    'snap/ipv4'
]

test('every packet fixture keeps appended trailing bytes through decode→encode', async (): Promise<void> => {
    const mismatches: string[] = []
    for (const name of AllPacketFixtureNames()) {
        if (TRAILING_KNOWN_BROKEN.includes(name)) continue
        for (const tail of ['00000000', 'deadbeef']) {
            const original: Buffer = Buffer.concat([LoadPacket(name).buffer, Buffer.from(tail, 'hex')])
            const encoded = await codec.encode(await codec.decode(original))
            if (encoded.packet.toString('hex') !== original.toString('hex')) {
                mismatches.push(`${name}+${tail} (orig ${original.length}B, encoded ${encoded.packet.length}B)`)
            }
        }
    }
    assert.deepStrictEqual(mismatches, [], `trailing bytes were not preserved for:\n  ${mismatches.join('\n  ')}`)
})

test('known bug: IPv4 payload is not bounded by Total Length (trailing bytes after an empty payload)', {todo: true}, async (): Promise<void> => {
    for (const name of TRAILING_KNOWN_BROKEN) {
        const original: Buffer = Buffer.concat([LoadPacket(name).buffer, Buffer.from('00000000', 'hex')])
        const encoded = await codec.encode(await codec.decode(original))
        assert.strictEqual(encoded.packet.toString('hex'), original.toString('hex'), name)
    }
})
