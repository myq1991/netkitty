import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {DemuxProducer} from '../types/DemuxProducer'
import {BufferToUInt16} from '../helper/BufferToNumber'
import {UInt16ToBuffer} from '../helper/NumberToBuffer'
import {InternetChecksum} from '../helper/Checksum'
import {CodecModule} from '../types/CodecModule'

export class UDP extends BaseHeader {

    /**
     * Calculate UDP Checksum
     * @protected
     * @param udpHeaderBuffer
     * @param record whether to record that there is no IP layer to calculate it over
     * @returns undefined when there is no IP layer beneath
     */
    protected calculateUDPChecksum(udpHeaderBuffer: Buffer, record: boolean = true): number | undefined {
        //The pseudo-header comes from the nearest IPv4/IPv6 layer beneath, past AH or IPv6 extension
        //headers. Same contract as TCP: a UDP layer with no IP beneath is a legitimate crafted stack,
        //so record it and leave the checksum 0 instead of dereferencing a missing layer.
        const pseudoHeader: Buffer | undefined = this.ipPseudoHeader(17, udpHeaderBuffer.length)
        if (!pseudoHeader) {
            if (record) this.recordError(this.instance.checksum.getPath(), 'Cannot compute UDP checksum: no IP layer beneath UDP')
            return undefined
        }
        //A computed 0x0000 is sent as 0xFFFF: 0 means "no checksum" (RFC 768).
        const checksum: number = InternetChecksum(pseudoHeader, udpHeaderBuffer)
        return checksum === 0 ? 0xFFFF : checksum
    }

    static #schemaCache: ProtocolJSONSchema | undefined

    //Class-cached SCHEMA (④): field closures are functions taking dynamic `this` via .call(this).
    //fieldUInt is a static factory, so `this.fieldUInt` below resolves against the class.
    public get SCHEMA(): ProtocolJSONSchema {
        return (UDP.#schemaCache ??= UDP.#buildSchema())
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
        type: 'object',
        properties: {
            //Migrated to the declarative field building block: one call replaces the hand-mirrored
            //decode/encode twin, byte-for-byte identical (proven by the unchanged golden + round-trip).
            srcport: this.fieldUInt('srcport', 0, 2, 'Source Port'),
            dstport: this.fieldUInt('dstport', 2, 2, 'Destination Port'),
            length: {
                type: 'integer',
                autoCalculated: true,
                label: 'Length',
                minimum: 0,
                maximum: 65535,
                decode: function (this: UDP): void {
                    this.instance.length.setValue(BufferToUInt16(this.readBytes(4, 2)))
                },
                encode: function (this: UDP): void {
                    const given: boolean = !this.isLeftOut(this.instance.length)
                    if (given) {
                        const length: number = this.instance.length.getValue(0)
                        this.instance.length.setValue(length)
                        this.writeBytes(4, UInt16ToBuffer(length))
                    } else {
                        this.instance.length.setValue(0)
                        this.writeBytes(4, UInt16ToBuffer(0))
                    }
                    this.addPostPacketEncodeHandler((): void => {
                        let startCount: boolean = false
                        let udpLength: number = 0
                        this.codecModules.forEach((codecModule: CodecModule): void => {
                            if (codecModule === this) startCount = true
                            if (startCount) udpLength += codecModule.length
                        })
                        if (given) return this.warnIfGivenDiffers(this.instance.length, udpLength)
                        this.instance.length.setValue(udpLength)
                        this.writeBytes(4, UInt16ToBuffer(udpLength))
                    }, 1)
                }
            },
            checksum: {
                type: 'integer',
                autoCalculated: true,
                label: 'Checksum',
                minimum: 0,
                maximum: 65535,
                decode: function (this: UDP): void {
                    this.instance.checksum.setValue(BufferToUInt16(this.readBytes(6, 2)))
                },
                encode: function (this: UDP): void {
                    const given: boolean = !this.isLeftOut(this.instance.checksum)
                    if (given) {
                        const checksum: number = this.instance.checksum.getValue(0)
                        this.instance.checksum.setValue(checksum)
                        this.writeBytes(6, UInt16ToBuffer(checksum))
                    } else {
                        this.writeBytes(6, UInt16ToBuffer(0))
                        this.instance.checksum.setValue(0)
                    }
                    this.addPostPacketEncodeHandler((): void => {
                        let startCount: boolean = false
                        let udpHeaderWithDataLength: number = 0
                        this.codecModules.forEach((codecModule: CodecModule): void => {
                            if (codecModule === this) startCount = true
                            if (startCount) udpHeaderWithDataLength += codecModule.length
                        })
                        const calculate: () => number | undefined = (): number | undefined => this.calculateUDPChecksum(this.packet.subarray(this.startPos, this.startPos + udpHeaderWithDataLength), !given)
                        if (given) {
                            //0 over IPv4 is "no checksum" (RFC 768), a value of its own
                            const checksum: number = this.instance.checksum.getValue(0)
                            if (checksum === 0 && this.nearestIPModule()?.id === 'ipv4') return
                            const calculated: number | undefined = this.withOctetsZeroed(6, 2, calculate)
                            if (calculated !== undefined) this.warnIfGivenDiffers(this.instance.checksum, calculated)
                            return
                        }
                        const calcChecksum: number = calculate() ?? 0
                        this.instance.checksum.setValue(calcChecksum)
                        this.writeBytes(6, UInt16ToBuffer(calcChecksum))
                    }, 2)
                }
            }
        }
    }
    }

    public readonly id: string = 'udp'

    public readonly matchKeys: string[] = ['ipproto:17']

    //Produces a port demux key from BOTH ports (a protocol's well-known port may be src or dst).
    public readonly demuxProducers: DemuxProducer[] = [
        {field: 'dstport', namespace: 'udpport', kind: 'uint'},
        {field: 'srcport', namespace: 'udpport', kind: 'uint'}
    ]

    public readonly name: string = 'User Datagram Protocol'

    public readonly nickname: string = 'UDP'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        //UDP sits above IPv4 (protocol field) or IPv6 (next-header field) — accept its demux value from
        //either, so match() stays consistent with the shared 'ipproto:17' dispatch key.
        if (this.prevCodecModule.instance.protocol.getValue() === 0x11) return true
        if (this.prevCodecModule.instance.nxt.getValue() === 0x11) return true
        return false
    }

}
