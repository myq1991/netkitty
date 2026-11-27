import {execFileSync} from 'node:child_process'
import {writeFileSync, mkdtempSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import path from 'node:path'

/**
 * Wireshark/tshark bridge used as a differential oracle: it dissects a raw Ethernet frame and
 * returns tshark's own field tree, so netkitty's decode can be checked against an independent
 * ground truth. This catches "symmetric-wrong" decodes (decode and encode share a wrong
 * interpretation) that a byte round-trip cannot see.
 */

export type TsharkLayers = {[layer: string]: {[field: string]: unknown}}

let cachedAvailable: boolean | undefined = undefined

/**
 * True if a usable tshark is on PATH. Cached; the differential tests skip themselves when false so
 * the suite still runs in environments without Wireshark installed.
 */
export function tsharkAvailable(): boolean {
    if (cachedAvailable !== undefined) return cachedAvailable
    try {
        execFileSync('tshark', ['--version'], {stdio: 'ignore'})
        cachedAvailable = true
    } catch (e) {
        cachedAvailable = false
    }
    return cachedAvailable
}

/**
 * Dissect a single Ethernet frame with tshark and return the first packet's layer/field tree.
 * The frame is wrapped in a minimal classic-pcap file (link type 1 = Ethernet).
 */
export function tsharkLayers(packet: Buffer): TsharkLayers {
    const globalHeader: Buffer = Buffer.alloc(24)
    globalHeader.writeUInt32LE(0xA1B2C3D4, 0) // magic (LE, µs)
    globalHeader.writeUInt16LE(2, 4)          // version major
    globalHeader.writeUInt16LE(4, 6)          // version minor
    globalHeader.writeUInt32LE(65535, 16)     // snaplen
    globalHeader.writeUInt32LE(1, 20)         // network = Ethernet
    const recordHeader: Buffer = Buffer.alloc(16)
    recordHeader.writeUInt32LE(packet.length, 8)  // incl_len
    recordHeader.writeUInt32LE(packet.length, 12) // orig_len
    const pcap: Buffer = Buffer.concat([globalHeader, recordHeader, packet])

    const dir: string = mkdtempSync(path.join(tmpdir(), 'nk-tshark-'))
    const file: string = path.join(dir, 'p.pcap')
    try {
        writeFileSync(file, pcap)
        const out: string = execFileSync('tshark', ['-r', file, '-T', 'json'], {maxBuffer: 32 * 1024 * 1024}).toString()
        const parsed: any[] = JSON.parse(out)
        const layers: TsharkLayers | undefined = parsed[0] && parsed[0]._source && parsed[0]._source.layers
        return layers ? layers : {}
    } finally {
        rmSync(dir, {recursive: true, force: true})
    }
}

/**
 * tshark's verbose (-V) dissection text of one Ethernet frame, for verdicts tshark only prints, such as
 * an OSPF checksum's "[correct]" / "[incorrect, should be …]" (OSPF has no checksum status field).
 */
export function tsharkVerbose(packet: Buffer): string {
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

/**
 * Run tshark once over many Ethernet frames (one pcap, one process) and return, per frame, the
 * requested fields with every occurrence kept (a field present in two layers yields two values, in
 * layer order). `prefs` are passed as `-o` options, e.g. 'tcp.check_checksum:TRUE'.
 */
export function tsharkFields(packets: Buffer[], fields: string[], prefs: string[] = []): {[field: string]: string[]}[] {
    const globalHeader: Buffer = Buffer.alloc(24)
    globalHeader.writeUInt32LE(0xA1B2C3D4, 0)
    globalHeader.writeUInt16LE(2, 4)
    globalHeader.writeUInt16LE(4, 6)
    globalHeader.writeUInt32LE(65535, 16)
    globalHeader.writeUInt32LE(1, 20)
    const records: Buffer[] = packets.map((packet: Buffer): Buffer => {
        const recordHeader: Buffer = Buffer.alloc(16)
        recordHeader.writeUInt32LE(packet.length, 8)
        recordHeader.writeUInt32LE(packet.length, 12)
        return Buffer.concat([recordHeader, packet])
    })
    const dir: string = mkdtempSync(path.join(tmpdir(), 'nk-tshark-'))
    const file: string = path.join(dir, 'p.pcap')
    try {
        writeFileSync(file, Buffer.concat([globalHeader, ...records]))
        const args: string[] = ['-r', file, ...prefs.flatMap((pref: string): string[] => ['-o', pref]), '-T', 'fields', '-E', 'separator=\t', '-E', 'occurrence=a', '-E', 'aggregator=,']
        for (const field of fields) args.push('-e', field)
        const out: string = execFileSync('tshark', args, {maxBuffer: 64 * 1024 * 1024}).toString()
        return out.split('\n').filter((line: string): boolean => line.length > 0).map((line: string): {[field: string]: string[]} => {
            const values: string[] = line.split('\t')
            return Object.fromEntries(fields.map((field: string, i: number): [string, string[]] => [field, values[i] ? values[i].split(',') : []]))
        })
    } finally {
        rmSync(dir, {recursive: true, force: true})
    }
}
