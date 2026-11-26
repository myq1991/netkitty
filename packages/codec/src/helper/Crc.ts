/**
 * Lookup table of a reflected (LSB-first) CRC: entry n is the register after shifting byte n through
 * the reversed polynomial eight times.
 * @param reversedPolynomial
 */
function ReflectedTable(reversedPolynomial: number): Uint32Array {
    const table: Uint32Array = new Uint32Array(256)
    for (let n: number = 0; n < 256; n++) {
        let register: number = n
        for (let bit: number = 0; bit < 8; bit++) register = register & 1 ? (register >>> 1) ^ reversedPolynomial : register >>> 1
        table[n] = register >>> 0
    }
    return table
}

const CRC32_TABLE: Uint32Array = ReflectedTable(0xEDB88320)

const CRC16_DNP_TABLE: Uint32Array = ReflectedTable(0xA6BC)

/**
 * CRC-32 as used by IEEE 802.3 / zlib (CRC-32/ISO-HDLC): polynomial 0x04C11DB7 processed reflected,
 * initial value 0xFFFFFFFF, final XOR 0xFFFFFFFF. Check value: Crc32('123456789') = 0xCBF43926.
 * @param buffer
 */
export function Crc32(buffer: Buffer): number {
    let register: number = 0xFFFFFFFF
    for (let i: number = 0; i < buffer.length; i++) register = CRC32_TABLE[(register ^ buffer[i]) & 0xFF] ^ (register >>> 8)
    return (register ^ 0xFFFFFFFF) >>> 0
}

/**
 * CRC-16/DNP (IEEE 1815 data link layer): polynomial 0x3D65 processed reflected, initial value 0,
 * final XOR 0xFFFF. DNP3 sends it low octet first. Check value: Crc16Dnp('123456789') = 0xEA82.
 * @param buffer
 */
export function Crc16Dnp(buffer: Buffer): number {
    let register: number = 0
    for (let i: number = 0; i < buffer.length; i++) register = CRC16_DNP_TABLE[(register ^ buffer[i]) & 0xFF] ^ (register >>> 8)
    return (register ^ 0xFFFF) & 0xFFFF
}

/**
 * CRC-16/CCITT-FALSE (the IEEE C37.118.2 CHK): polynomial 0x1021 processed MSB-first, initial value
 * 0xFFFF, no final XOR. Check value: Crc16CcittFalse('123456789') = 0x29B1.
 * @param buffer
 */
export function Crc16CcittFalse(buffer: Buffer): number {
    let register: number = 0xFFFF
    for (let i: number = 0; i < buffer.length; i++) {
        register ^= buffer[i] << 8
        for (let bit: number = 0; bit < 8; bit++) register = register & 0x8000 ? ((register << 1) ^ 0x1021) & 0xFFFF : (register << 1) & 0xFFFF
    }
    return register
}
