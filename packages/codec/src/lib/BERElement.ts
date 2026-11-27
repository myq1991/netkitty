/**
 * BER (X.690) TLV elements as they appear on the wire, for headers that need the exact layout rather
 * than a re-encoded view: node-tlv rebuilds every length field in minimal form, so a long-form length
 * (82 00b2 where 81 b2 would do) loses its octets and the span computed from it comes out short.
 */
export type BERElement = {
    //Tag octets as one number (high-tag-number form included)
    tag: number
    //The constructed bit of the first tag octet: the value is itself a run of elements
    constructed: boolean
    //Octets the length field took: 1 for the short form, 2 to 5 for the long form
    lengthOctets: number
    value: Buffer
    //Offset just past the element in the buffer it was read from
    end: number
    //The length ran past the bytes available: value holds only the bytes that were there
    truncated: boolean
}

/**
 * Read the BER element at `offset` of `buffer`. Undefined when its tag and length do not fit in the
 * buffer, or the length uses the indefinite form or more than 4 octets.
 * @param buffer
 * @param offset
 * @constructor
 */
export function ReadBERElement(buffer: Buffer, offset: number): BERElement | undefined {
    let position: number = offset
    if (position >= buffer.length) return undefined
    let tag: number = buffer[position++]
    const constructed: boolean = !!(tag & 0x20)
    if ((tag & 0x1f) === 0x1f) {
        let more: boolean = true
        while (more) {
            if (position >= buffer.length || position - offset > 3) return undefined
            more = !!(buffer[position] & 0x80)
            tag = tag * 256 + buffer[position++]
        }
    }
    if (position >= buffer.length) return undefined
    let length: number = buffer[position++]
    let lengthOctets: number = 1
    if (length & 0x80) {
        const count: number = length & 0x7f
        if (count === 0 || count > 4 || position + count > buffer.length) return undefined
        length = 0
        for (let i: number = 0; i < count; i++) length = length * 256 + buffer[position++]
        lengthOctets = 1 + count
    }
    const end: number = Math.min(position + length, buffer.length)
    return {tag: tag, constructed: constructed, lengthOctets: lengthOctets, value: buffer.subarray(position, end), end: end, truncated: position + length > buffer.length}
}

/**
 * Read the consecutive BER elements filling `buffer`, up to the first one that cannot be read
 * @param buffer
 * @constructor
 */
export function ReadBERElements(buffer: Buffer): BERElement[] {
    const elements: BERElement[] = []
    let offset: number = 0
    while (offset < buffer.length) {
        const element: BERElement | undefined = ReadBERElement(buffer, offset)
        if (!element) break
        elements.push(element)
        offset = element.end
    }
    return elements
}

/**
 * Why the BER elements filling `buffer` are not well-formed, or undefined when they are: every
 * element, and every element inside a constructed one, is readable and ends inside its parent, and
 * the elements fill each parent exactly.
 * @param buffer
 * @param base offset of `buffer` in the region reported on
 * @constructor
 */
export function MalformedBER(buffer: Buffer, base: number = 0): string | undefined {
    let offset: number = 0
    while (offset < buffer.length) {
        const element: BERElement | undefined = ReadBERElement(buffer, offset)
        if (!element) return `no BER element can be read at offset ${base + offset}`
        if (element.truncated) return `the BER element at offset ${base + offset} runs past the octets available`
        if (element.constructed) {
            const reason: string | undefined = MalformedBER(element.value, base + element.end - element.value.length)
            if (reason) return reason
        }
        offset = element.end
    }
    return undefined
}

/**
 * Octets of the minimal BER length field for `length` content octets
 * @param length
 * @constructor
 */
export function MinimalBERLengthOctets(length: number): number {
    let octets: number = 1
    if (length < 0x80) return octets
    for (let remaining: number = length; remaining > 0; remaining = Math.floor(remaining / 256)) octets++
    return octets
}

/**
 * Encode a BER element. Its length field takes `lengthOctets` octets when that form can hold the
 * length, else the minimal form.
 * @param tag
 * @param value
 * @param lengthOctets
 * @constructor
 */
export function EncodeBERElement(tag: number, value: Buffer, lengthOctets?: number): Buffer {
    const tagOctets: number[] = []
    for (let remaining: number = tag; !tagOctets.length || remaining > 0; remaining = Math.floor(remaining / 256)) tagOctets.unshift(remaining % 256)
    const minimal: number = MinimalBERLengthOctets(value.length)
    const octets: number = lengthOctets !== undefined && Number.isInteger(lengthOctets) && lengthOctets >= minimal && lengthOctets <= 5 ? lengthOctets : minimal
    const lengthField: Buffer = Buffer.alloc(octets)
    if (octets === 1) {
        lengthField[0] = value.length
    } else {
        lengthField[0] = 0x80 | (octets - 1)
        for (let i: number = octets - 1, remaining: number = value.length; i > 0; i--, remaining = Math.floor(remaining / 256)) lengthField[i] = remaining % 256
    }
    return Buffer.concat([Buffer.from(tagOctets), lengthField, value])
}
