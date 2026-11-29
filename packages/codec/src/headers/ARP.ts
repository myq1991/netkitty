import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {UInt16ToHex, UInt8ToHex} from '../helper/NumberToHex'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {HexToUInt16} from '../helper/HexToNumber'
import {BufferToUInt16, BufferToUInt8} from '../helper/BufferToNumber'
import {BufferToHex} from '../helper/BufferToHex'
import {UInt16ToBuffer, UInt8ToBuffer} from '../helper/NumberToBuffer'
import {BufferToIPv4} from '../helper/BufferToIP'
import {IPv4ToBuffer} from '../helper/IPToBuffer'

/**
 * ARP — Address Resolution Protocol (RFC 826), carried directly on Ethernet with EtherType 0x0806.
 * This codec decodes the classic 28-octet IPv4-over-Ethernet ARP packet, whose wire layout is: a 16-bit
 * Hardware Type (`hardware.type`, offset 0), a 16-bit Protocol Type (`protocol.type`, offset 2, kept as a
 * 4-hex string e.g. "0800"), an 8-bit Hardware Address Length (`hardware.size`, offset 4), an 8-bit
 * Protocol Address Length (`protocol.size`, offset 5), a 16-bit Opcode (offset 6; 1 request, 2 reply,
 * 3 RARP request, 4 RARP reply — other values are flagged as an error but kept), then the four address
 * fields: Sender MAC (`sender.mac`, 6 octets, offset 8) and Sender IPv4 (`sender.ipv4`, 4 octets, offset
 * 14), Target MAC (`target.mac`, 6 octets, offset 18) and Target IPv4 (`target.ipv4`, 4 octets, offset
 * 24). The schema groups the two `hardware`/`protocol` sub-objects and two `sender`/`target` sub-objects
 * for the UI, but each field reads its own fixed offset, so the on-wire interleaving is preserved.
 *
 * The 6-octet MAC and 4-octet IPv4 widths are fixed here (Ethernet + IPv4 ARP), independent of the
 * declared hardware/protocol sizes. Values are range-clamped rather than rejected. match() keys purely
 * on the parent's EtherType being 0x0806. When the declared sizes are 6 and 4, the bytes after the 28
 * octets (Ethernet padding) decode as a `trailer` layer (see payloadEnd).
 */
export class ARP extends BaseHeader {

    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            hardware: {
                type: 'object',
                label: 'Hardware',
                properties: {
                    type: {
                        type: 'number',
                        label: 'Type',
                        minimum: 0,
                        maximum: 65535,
                        //Ethernet, the hardware the MAC addresses below are
                        default: 1,
                        decode: (): void => {
                            //Hardware type is an unsigned 16-bit field (RFC 826); a signed read would
                            //turn values >= 0x8000 negative and mismatch the unsigned encode path.
                            this.instance.hardware.type.setValue(BufferToUInt16(this.readBytes(0, 2)))
                        },
                        encode: (): void => {
                            let hwType: number = this.instance.hardware.type.getValue(1)
                            if (hwType > 65535) {
                                this.recordError(this.instance.hardware.type.getPath(), 'Maximum value is 65535')
                                hwType = 65535
                            }
                            if (hwType < 0) {
                                this.recordError(this.instance.hardware.type.getPath(), 'Minimum value is 0')
                                hwType = 0
                            }
                            this.instance.hardware.type.setValue(hwType)
                            this.writeBytes(0, UInt16ToBuffer(hwType))
                        }
                    },
                    //The octets of each MAC address, which this header always writes as 6
                    size: {
                        type: 'number',
                        autoCalculated: true,
                        label: 'Size',
                        minimum: 0,
                        maximum: 255,
                        decode: (): void => {
                            this.instance.hardware.size.setValue(BufferToUInt8(this.readBytes(4, 1)))
                        },
                        encode: (): void => {
                            const given: boolean = !this.isLeftOut(this.instance.hardware.size)
                            let hwSize: number = this.instance.hardware.size.getValue(6)
                            if (given) this.warnIfGivenDiffers(this.instance.hardware.size, 6)
                            if (hwSize > 255) {
                                this.recordError(this.instance.hardware.size.getPath(), 'Maximum value is 255')
                                hwSize = 255
                            }
                            if (hwSize < 0) {
                                this.recordError(this.instance.hardware.size.getPath(), 'Minimum value is 0')
                                hwSize = 0
                            }
                            this.instance.hardware.size.setValue(hwSize)
                            this.writeBytes(4, UInt8ToBuffer(hwSize))
                        }
                    }
                }
            },
            protocol: {
                type: 'object',
                label: 'Protocol',
                properties: {
                    type: {
                        type: 'string',
                        label: 'Type',
                        minLength: 4,
                        maxLength: 4,
                        contentEncoding: StringContentEncodingEnum.HEX,
                        //IPv4, the protocol the addresses below are
                        default: '0800',
                        decode: (): void => {
                            this.instance.protocol.type.setValue(BufferToHex(this.readBytes(2, 2)))
                        },
                        encode: (): void => {
                            const protoTypeHex: string = this.instance.protocol.type.getValue('0800')
                            let protoType: number = HexToUInt16(protoTypeHex)
                            if (isNaN(protoType)) {
                                this.recordError(this.instance.protocol.type.getPath(), 'Invalid hex value')
                                protoType = 0
                            }
                            this.instance.protocol.type.setValue(protoType)
                            this.writeBytes(2, UInt16ToBuffer(protoType))
                        }
                    },
                    //The octets of each IPv4 address, which this header always writes as 4
                    size: {
                        type: 'number',
                        autoCalculated: true,
                        label: 'Size',
                        minimum: 0,
                        maximum: 255,
                        decode: (): void => {
                            this.instance.protocol.size.setValue(BufferToUInt8(this.readBytes(5, 1)))
                        },
                        encode: (): void => {
                            const given: boolean = !this.isLeftOut(this.instance.protocol.size)
                            let protoSize: number = this.instance.protocol.size.getValue(4)
                            if (given) this.warnIfGivenDiffers(this.instance.protocol.size, 4)
                            if (protoSize > 255) {
                                this.recordError(this.instance.protocol.size.getPath(), 'Maximum value is 255')
                                protoSize = 255
                            }
                            if (protoSize < 0) {
                                this.recordError(this.instance.protocol.size.getPath(), 'Minimum value is 0')
                                protoSize = 0
                            }
                            this.instance.protocol.size.setValue(protoSize)
                            this.writeBytes(5, UInt8ToBuffer(protoSize))
                        }
                    }
                }
            },
            opcode: {
                type: 'integer',
                label: 'Opcode',
                //A value field (any 16-bit opcode can be decoded and must re-encode); 1–4 are the
                //request/reply/RARP codes, anything else is flagged, not rejected. Default: a request.
                minimum: 0,
                maximum: 65535,
                default: 1,
                decode: (): void => {
                    this.instance.opcode.setValue(BufferToUInt16(this.readBytes(6, 2)))
                    if (![1, 2, 3, 4].includes(this.instance.opcode.getValue())) this.recordError(this.instance.opcode.getPath(), 'Opcode should be 1, 2, 3 or 4')
                },
                encode: (): void => {
                    const opcode: number = this.instance.opcode.getValue(1)
                    if (![1, 2, 3, 4].includes(opcode)) this.recordError(this.instance.opcode.getPath(), 'Opcode should be 1, 2, 3 or 4')
                    this.instance.opcode.setValue(opcode)
                    this.writeBytes(6, UInt16ToBuffer(opcode))
                }
            },
            sender: {
                type: 'object',
                label: 'Sender',
                properties: {
                    mac: {
                        type: 'string',
                        label: 'MAC address',
                        minLength: 17,
                        maxLength: 17,
                        contentEncoding: StringContentEncodingEnum.MAC,
                        decode: (): void => {
                            const macAddrBuffer: Buffer = Buffer.alloc(6, this.readBytes(8, 6))
                            this.instance.sender.mac.setValue(Array.from(macAddrBuffer).map((value: number): string => UInt8ToHex(value)).join(':'))
                        },
                        encode: (): void => {
                            const macStr: string = this.instance.sender.mac.getValue('00:00:00:00:00:00', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            const rawMacBuffer: Buffer = Buffer.from(macStr.split(':').map((value: string): number => parseInt(value, 16)).map((value: number): number => value ? value : 0))
                            if (rawMacBuffer.length !== 6) this.recordError(this.instance.sender.mac.getPath(), 'Invalid MAC address length')
                            this.writeBytes(8, Buffer.alloc(6, rawMacBuffer))
                        }
                    },
                    ipv4: {
                        type: 'string',
                        label: 'IP address',
                        minLength: 7,
                        maxLength: 15,
                        contentEncoding: StringContentEncodingEnum.IPv4,
                        decode: (): void => {
                            const ipv4Buffer: Buffer = Buffer.alloc(4, this.readBytes(14, 4))
                            this.instance.sender.ipv4.setValue(BufferToIPv4(ipv4Buffer))
                        },
                        encode: (): void => {
                            const ipv4Str: string = this.instance.sender.ipv4.getValue('0.0.0.0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            this.writeBytes(14, IPv4ToBuffer(ipv4Str))
                        }
                    }
                }
            },
            target: {
                type: 'object',
                label: 'Target',
                properties: {
                    mac: {
                        type: 'string',
                        label: 'MAC address',
                        minLength: 17,
                        maxLength: 17,
                        contentEncoding: StringContentEncodingEnum.MAC,
                        decode: (): void => {
                            const macAddrBuffer: Buffer = Buffer.alloc(6, this.readBytes(18, 6))
                            this.instance.target.mac.setValue(Array.from(macAddrBuffer).map((value: number): string => UInt8ToHex(value)).join(':'))
                        },
                        encode: (): void => {
                            const macStr: string = this.instance.target.mac.getValue('00:00:00:00:00:00', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            const rawMacBuffer: Buffer = Buffer.from(macStr.split(':').map((value: string): number => parseInt(value, 16)).map((value: number): number => value ? value : 0))
                            if (rawMacBuffer.length !== 6) this.recordError(this.instance.target.mac.getPath(), 'Invalid MAC address length')
                            this.writeBytes(18, Buffer.alloc(6, rawMacBuffer))
                        }
                    },
                    ipv4: {
                        type: 'string',
                        label: 'IP address',
                        minLength: 7,
                        maxLength: 15,
                        contentEncoding: StringContentEncodingEnum.IPv4,
                        decode: (): void => {
                            const ipv4Buffer: Buffer = Buffer.alloc(4, this.readBytes(24, 4))
                            this.instance.target.ipv4.setValue(BufferToIPv4(ipv4Buffer))
                        },
                        encode: (): void => {
                            const ipv4Str: string = this.instance.target.ipv4.getValue('0.0.0.0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            this.writeBytes(24, IPv4ToBuffer(ipv4Str))
                        }
                    }
                }
            }
        }
    }

    public readonly id: string = 'arp'

    public readonly matchKeys: string[] = ['ethertype:0806']

    public readonly name: string = 'Address Resolution Protocol'

    public readonly nickname: string = 'ARP'

    public payloadEnd(): number | undefined {
        //An Ethernet/IPv4 ARP packet ends after its 28 octets, so what follows is Ethernet padding. Other
        //declared address sizes set no bound: the fixed-width fields do not cover such a packet.
        const ethernetIPv4: boolean = this.instance.hardware.size.getValue() === 6 && this.instance.protocol.size.getValue() === 4
        return ethernetIPv4 ? this.endPos : undefined
    }

    public match(): boolean {
        if (!this.prevCodecModule) return false
        //The fields model the 28-octet Ethernet/IPv4 ARP packet; a shorter one is left to raw (byte-exact).
        if (this.packet.length - this.startPos < 28) return false
        return this.prevEtherType() === UInt16ToHex(0x0806)
    }

}
