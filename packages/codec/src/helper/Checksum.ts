/**
 * The Internet checksum (RFC 1071): the ones' complement of the ones' complement sum of the data as
 * big-endian 16-bit words, an odd trailing octet padded with a zero octet. Pass the pseudo-header and
 * the covered bytes as separate buffers; they are summed as one stream, so every buffer but the last
 * should have an even length. The checksum field itself must be zero (or excluded) in the input.
 * @param buffers
 */
export function InternetChecksum(...buffers: Buffer[]): number {
    let sum: number = 0
    let odd: number = -1
    for (const buffer of buffers) {
        for (let i: number = 0; i < buffer.length; i++) {
            if (odd < 0) {
                odd = buffer[i]
            } else {
                sum += (odd << 8) | buffer[i]
                odd = -1
            }
        }
    }
    if (odd >= 0) sum += odd << 8
    while (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >>> 16)
    return (~sum) & 0xFFFF
}

/** CRC-32C (Castagnoli) lookup table for the reflected polynomial 0x82F63B78, built once. */
const CRC32C_TABLE: Uint32Array = ((): Uint32Array => {
    const table: Uint32Array = new Uint32Array(256)
    for (let n: number = 0; n < 256; n++) {
        let crc: number = n
        for (let k: number = 0; k < 8; k++) crc = (crc & 1) ? (crc >>> 1) ^ 0x82F63B78 : crc >>> 1
        table[n] = crc >>> 0
    }
    return table
})()

/**
 * CRC-32C (Castagnoli, RFC 9260 appendix A): reflected, initial value and final XOR 0xFFFFFFFF.
 * Returns the CRC as an unsigned 32-bit number; SCTP puts it on the wire least significant byte
 * first. The buffers are processed as one stream; the checksum field itself must be zero in the input.
 * @param buffers
 */
export function CRC32c(...buffers: Buffer[]): number {
    let crc: number = 0xFFFFFFFF
    for (const buffer of buffers) {
        for (let i: number = 0; i < buffer.length; i++) crc = CRC32C_TABLE[(crc ^ buffer[i]) & 0xFF] ^ (crc >>> 8)
    }
    return (crc ^ 0xFFFFFFFF) >>> 0
}
