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
