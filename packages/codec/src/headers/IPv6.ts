import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {DemuxProducer} from '../types/DemuxProducer'
import {UInt16ToHex} from '../helper/NumberToHex'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToUInt16, BufferToUInt8} from '../helper/BufferToNumber'
import {UInt16ToBuffer, UInt8ToBuffer} from '../helper/NumberToBuffer'
import {BufferToIPv6} from '../helper/BufferToIP'
import {IPv6ToBuffer} from '../helper/IPToBuffer'
import {CodecModule} from '../types/CodecModule'

/**
 * IPv6 — Internet Protocol version 6 (RFC 8200), carried on Ethernet with EtherType 0x86dd. This codec
 * decodes the 40-octet fixed header: a 4-bit Version (`version`, offset 0), an 8-bit Traffic Class split
 * into a 6-bit DSCP (`tclass.dscp`) and 2-bit ECN (`tclass.ecn`), a 20-bit Flow Label (`flow`), a 16-bit
 * Payload Length (`plen`, offset 4), an 8-bit Next Header (`nxt`, offset 6), an 8-bit Hop Limit (`hllm`,
 * offset 7), and the 16-octet Source (`sip`, offset 8) and Destination (`dip`, offset 24) addresses. It
 * stops at the fixed header: `nxt` is published as an `ipproto` demux key, so extension headers and the
 * upper-layer protocol (TCP/UDP/ICMPv6/OSPF…) are decoded by the next module.
 *
 * Payload Length is honor-else-derive: a supplied value is written as-is, but when it is 0 on encode a
 * post-packet-encode handler sums the byte length of this header and everything after it, subtracts the
 * 40-octet header, and writes the result (falling back to 0 when it exceeds 65535, as a Hop-by-Hop Jumbo
 * Payload would). match() accepts the normal `ethertype:86dd` path, and — being in the heuristic chain —
 * also an IPv6 payload inside a bare-IP GTP-U tunnel (parent id `gtp` with a version nibble of 6) or a
 * GENEVE/GRE tunnel whose Protocol Type is 0x86dd.
 */
export class IPv6 extends BaseHeader {

    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            version: {
                default: 6,
                type: 'integer',
                label: 'Version',
                minimum: 0,
                maximum: 15,
                decode: (): void => {
                    this.instance.version.setValue(this.readBits(0, 1, 0, 4))
                },
                encode: (): void => {
                    const version: number = this.instance.version.getValue(6, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.version.setValue(version)
                    this.writeBits(0, 1, 0, 4, version)
                }
            },
            tclass: {
                type: 'object',
                label: 'Traffic Class',
                properties: {
                    dscp: {
                        type: 'integer',
                        minimum: 0,
                        maximum: 63,
                        label: 'Differentiated Services Codepoint',
                        decode: (): void => {
                            this.instance.tclass.dscp.setValue(this.readBits(0, 4, 4, 6))
                        },
                        encode: (): void => {
                            const dscp: number = this.instance.tclass.dscp.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            this.instance.tclass.dscp.setValue(dscp)
                            this.writeBits(0, 4, 4, 6, dscp)
                        }
                    },
                    ecn: {
                        type: 'integer',
                        label: 'Explicit Congestion Notification',
                        minimum: 0,
                        maximum: 3,
                        decode: (): void => {
                            this.instance.tclass.ecn.setValue(this.readBits(0, 4, 10, 2))
                        },
                        encode: (): void => {
                            const ecn: number = this.instance.tclass.ecn.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            this.instance.tclass.ecn.setValue(ecn)
                            this.writeBits(0, 4, 10, 2, ecn)
                        }
                    }
                }
            },
            flow: {
                type: 'integer',
                label: 'Flow Label',
                minimum: 0,
                maximum: 1048575,
                decode: (): void => {
                    this.instance.flow.setValue(this.readBits(1, 3, 4, 20))
                },
                encode: (): void => {
                    const flow: number = this.instance.flow.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.flow.setValue(flow)
                    this.writeBits(1, 3, 4, 20, flow)
                }
            },
            plen: {
                type: 'integer',
                autoCalculated: true,
                label: 'Payload Length',
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    this.instance.plen.setValue(BufferToUInt16(this.readBytes(4, 2)))
                },
                encode: (): void => {
                    const leftOut: boolean = this.isLeftOut(this.instance.plen)
                    const plen: number = this.instance.plen.getValue(0)
                    this.instance.plen.setValue(plen)
                    this.writeBytes(4, UInt16ToBuffer(plen))
                    if (leftOut) {
                        this.addPostPacketEncodeHandler((): void => {
                            let startCount: boolean = false
                            let totalLength: number = 0
                            this.codecModules.forEach((codecModule: CodecModule): void => {
                                if (codecModule === this) startCount = true
                                if (startCount) totalLength += codecModule.length
                            })
                            let payloadLength: number = totalLength - 40
                            //The length is set to zero when a Hop-by-Hop extension header carries a Jumbo Payload option
                            if (payloadLength > 65535) payloadLength = 0
                            this.instance.plen.setValue(payloadLength)
                            this.writeBytes(4, UInt16ToBuffer(payloadLength))

                        })
                    }
                }
            },
            nxt: {
                autoCalculated: true,
                type: 'integer',
                label: 'Next Header',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    this.instance.nxt.setValue(BufferToUInt8(this.readBytes(6, 1)))
                },
                encode: (): void => {
                    const nxt: number = this.instance.nxt.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.nxt.setValue(nxt)
                    this.writeBytes(6, UInt8ToBuffer(nxt))
                }
            },
            hllm: {
                type: 'integer',
                label: 'Hop Limit',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    this.instance.hllm.setValue(BufferToUInt8(this.readBytes(7, 1)))
                },
                encode: (): void => {
                    const hllm: number = this.instance.hllm.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.hllm.setValue(hllm)
                    this.writeBytes(7, UInt8ToBuffer(hllm))
                }
            },
            sip: {
                type: 'string',
                label: 'Source Address',
                contentEncoding: StringContentEncodingEnum.IPv6,
                decode: (): void => {
                    this.instance.sip.setValue(BufferToIPv6(this.readBytes(8, 16)))
                },
                encode: (): void => {
                    const sip: string = this.instance.sip.getValue('0000:0000:0000:0000:0000:0000:0000:0000', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.sip.setValue(sip)
                    this.writeBytes(8, IPv6ToBuffer(sip))
                }
            },
            dip: {
                type: 'string',
                label: 'Destination Address',
                contentEncoding: StringContentEncodingEnum.IPv6,
                decode: (): void => {
                    this.instance.dip.setValue(BufferToIPv6(this.readBytes(24, 16)))
                },
                encode: (): void => {
                    const dip: string = this.instance.dip.getValue('0000:0000:0000:0000:0000:0000:0000:0000', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.dip.setValue(dip)
                    this.writeBytes(24, IPv6ToBuffer(dip))
                }
            }
        }
    }

    public id: string = 'ipv6'

    public readonly matchKeys: string[] = ['ethertype:86dd']

    //Also in the heuristic chain so IPv6 can be recognized as the inner payload of a bare-IP tunnel
    //(GTP-U G-PDU). The etherType path below still handles the ethertype:86dd bucket unchanged.
    public readonly heuristicFallback: boolean = true

    public readonly demuxProducers: DemuxProducer[] = [{field: 'nxt', namespace: 'ipproto', kind: 'uint'}]

    public name: string = 'Internet Protocol Version 6'

    public nickname: string = 'IPv6'

    public payloadEnd(): number | undefined {
        //Payload Length counts everything after this 40-octet header, extension headers included. 0 (a
        //Jumbo Payload, or a segmentation-offload capture) sets no bound.
        const payloadLength: number = this.instance.plen.getValue(0)
        return payloadLength > 0 ? this.endPos + payloadLength : undefined
    }

    public match(): boolean {
        if (!this.prevCodecModule) return false
        //Normal path (unchanged): a parent that demuxed to IPv6 via its etherType field.
        if (this.prevCodecModule.instance.etherType.getValue() === UInt16ToHex(0x86dd)) return true
        //Bare-IP tunnel path (GTP-U): no inner-protocol field, so match by the IPv6 version nibble. The
        //tunnel-parent id gate MUST come first — a 4-bit nibble alone is too weak a signature.
        if (['gtp'].includes(this.prevCodecModule.id) && (this.readBytes(0, 1, true)[0] >> 4) === 6) return true
        //Typed-tunnel path: GENEVE/GRE carry a Protocol Type (an EtherType), so trust that self-describing
        //field rather than the weak version nibble — the ethertype demux already routed us here.
        if ((this.prevCodecModule.id === 'geneve' || this.prevCodecModule.id === 'gre') && this.prevCodecModule.instance.protocolType.getValue() === UInt16ToHex(0x86dd)) return true
        return false
    }

}
