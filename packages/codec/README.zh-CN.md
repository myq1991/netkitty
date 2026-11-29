<p align="center">
  <img src="https://raw.githubusercontent.com/myq1991/netkitty/main/assets/NetKittyLogo.webp" alt="NetKitty" width="180">
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@netkitty/codec"><img src="https://img.shields.io/npm/v/@netkitty/codec?style=flat-square&labelColor=162032&color=2979ff&logo=npm&logoColor=white" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/@netkitty/codec"><img src="https://img.shields.io/npm/dm/@netkitty/codec?style=flat-square&labelColor=162032&color=22c55e&logo=npm&logoColor=white" alt="npm downloads"></a>
  <a href="https://github.com/myq1991/netkitty/blob/main/LICENSE"><img src="https://img.shields.io/npm/l/@netkitty/codec?style=flat-square&labelColor=162032&color=2979ff" alt="license"></a>
</p>

# @netkitty/codec

schema 驱动的协议编解码器,负责把报文各层协议头在字节和结构之间来回转换——覆盖**189 种协议**,贯穿整个
协议栈。每一个协议头都是一份**可执行的 JSON Schema**,
同一份声明同时充当字段树、字节级编解码逻辑、输入校验器,以及界面所需的表单元数据。它的设计取向是从一个
图形化的报文编辑器(可编程的 Wireshark)倒推出来的,而不是追求吞吐的解析器。纯 TypeScript,不依赖任何
原生模块:全程只操作内存里的 `Buffer`,因此**在 Node 和浏览器里都能原样运行**。

**协议覆盖**贯穿链路层与网络层(Ethernet、VLAN/802.1Q、ARP、IPv4/IPv6、ICMP/ICMPv6、MPLS、GRE、VXLAN、
GENEVE)、传输层(TCP、UDP、SCTP、DCCP、QUIC),以及主流应用层(HTTP、HTTP/2、TLS/DTLS、DNS/mDNS、
DHCP/DHCPv6、MQTT/MQTT-SN、CoAP、AMQP、Kafka、MongoDB、MySQL、PostgreSQL、Redis、SSH、LDAP、Kerberos、
SNMP、NTP、PTP、SIP/RTP/RTCP、RTSP、SMB、NFS、RADIUS、Diameter、WireGuard、GTP)。而它真正的差异化在于一整套
**工业 / OT / SCADA** 协议:Modbus(TCP/UDP)、DNP3、IEC 104、IEC 61850(GOOSE、Sampled Values、MMS、
R-GOOSE)、S7comm、OPC UA(含 PubSub)、PROFINET RT、EtherCAT、EtherNet/IP、BACnet/IP、POWERLINK、
HART-IP、Omron FINS、SLMP、CODESYS、C37.118、SercosIII、GE-SRTP。

> English docs: [README.md](./README.md)

## 安装

```bash
npm i @netkitty/codec
# 或者用聚合包:import {Codec} from 'netkitty/codec'
#   协议头类和转换 helper 都从 netkitty/codec 一并导出
```

## 快速上手

解码把原始字节变成一列有序的协议层,编码则把协议层还原成字节。解码得到的结果本身就是一份合法的编码输入,
所以两者是严格互逆的(读取 → 修改 → 重新生成)。

```ts
import {Codec, HexToBuffer} from '@netkitty/codec'

const codec = new Codec()

// 解码:Buffer → 分层结果(最外层在前)
const packet = HexToBuffer('ffffffffffff0011223344550806...')
const layers = await codec.decode(packet)

layers[0]        // {id: 'eth', name: 'Ethernet II', nickname: 'ETH', protocol: true, errors: [], data: {...}}
layers[0].data   // {dmac: 'ff:ff:ff:ff:ff:ff', smac: '00:11:22:33:44:55', etherType: '0806'}
layers[0].errors // [] —— 逐字段的错误累积在这里,解码永远不会抛异常

// 编码:分层结果 → Buffer。把解码得到的各层直接喂回去,就能重新生成这个报文。
const {packet: rebuilt, errors} = await codec.encode(layers)
rebuilt.equals(packet)   // 对于结构完好的报文为 true —— 解码/编码严格往返一致
```

想从零构造一个报文,只要按从外到内的顺序给 `encode` 传一组 `{id, data}` 输入即可;没填的字段会用
schema 里的默认值补齐,表单传来的字符串也会被自动转换成对应类型。默认值取常用值(IPv4 TTL 和 IPv6 Hop
Limit 为 64,TCP 窗口为 65535);后面没有下一层时,IPv6、Hop-by-Hop、AH 的下一头部为 59(No Next Header),
802.1Q、HSR、GRE、GENEVE 的 EtherType 为 88B5(IEEE 802 Local Experimental,Ethernet 仍为 0000)。没填的长度、计数和校验和会自动计算;
上一层用来区分下一层的字段如果没填(`eth`/`vlan`/`hsr`/`gre`/`geneve`/`snap` 的 EtherType、IPv4 的
`protocol`、IPv6 的 `nxt`),会按后面那一层自动填写(eth 后面接 LLC 时填 IEEE 802.3 长度)。显式填写的值
(包括 0)总是原样写出,所以可以有意构造错误的校验和或长度。想让某个字段自动计算,就不要传它:整数字段传
`null` 会被转换成 0 并照写,传 `''` 会校验失败;十六进制字段传 `''` 或 `null` 则等同于不填。`encode` 在
副本上工作,不会修改传入的对象:

```ts
const {packet} = await codec.encode([
  {id: 'eth', data: {dmac: 'ff:ff:ff:ff:ff:ff', smac: '00:11:22:33:44:55'}},   // etherType → '0800'
  {id: 'ipv4', data: {sip: '192.168.0.1', dip: '192.168.0.2'}},                // protocol → 17
  {id: 'udp', data: {srcport: 12345, dstport: 53}}
])
```

### 方法签名

```ts
class Codec {
  constructor(customCodecs?: CodecModuleConstructor[])           // 覆盖或扩展内置协议头
  decode(packet: Buffer): Promise<CodecDecodeResult[]>
  encode(inputs: CodecEncodeInput[]): Promise<CodecEncodeResult>
}

type CodecDecodeResult = {
  id: string                 // 协议 id,如 'eth'、'ipv4'、'tcp'
  name: string               // 可读名称,如 'Ethernet II'
  nickname: string           // 简称,如 'ETH'
  protocol: boolean          // 该层是否为真正的协议(原始载荷为 false)
  errors: CodecErrorInfo[]   // {id, path, message, severity}[] —— 用字段路径定位的解码错误
  data: HeaderTreeNode       // 解码出来的字段树
}

type CodecEncodeInput  = Pick<CodecDecodeResult, 'id' | 'data'> & Partial<Omit<CodecDecodeResult, 'id' | 'data'>>
type CodecEncodeResult = {packet: Buffer, errors: CodecErrorInfo[]}

type CodecErrorInfo = {
  id: string                 // 协议层 id
  path: string               // 层内的点分字段路径,如 'flags.df'、'options[0].kind'
  message: string            // 如 'Not Found'、'IPv4 version should be 4'
  severity?: 'error' | 'warning' | 'info'   // 内置编解码器总会填写,含义见下文
  code?: CodecErrorCode      // 问题的类别,有类别的才有,见下文
  layerIndex?: number        // 仅 encode():这一层在 encode() 输入数组里的下标
  given?: number | string    // 仅 GIVEN_DIFFERS:给出的值
  calculated?: number | string   // 仅 GIVEN_DIFFERS:encode 按实际写出的内容算出的值
  tcpContinuation?: boolean  // 仅 GIVEN_DIFFERS:在 TCP 上,PDU 可能在下一段继续
}
```

## 关键概念

### 一份可执行 schema,四重身份

每个协议头都继承 `BaseHeader`,并声明一份 `SCHEMA`(即 `ProtocolJSONSchema`)。这一份声明同时扮演
四个角色:

1. **字段树结构**——决定解码/编码后数据的形状。
2. **编解码逻辑**——每个字段内嵌 `decode`/`encode` 闭包,通过 `this.readBytes/writeBytes` 和
   `this.readBits/writeBits` 读写共享的报文缓冲区(偏移量都相对于当前协议头;写入时缓冲区会自动扩容,
   因此无需预先计算长度)。字段值存放在 `this.instance` 上,它是一个 `FlexibleObject`——一个会记录
   路径的代理对象,深层访问永远不会抛异常,并能给出精确的点分字段路径(如 `options[3].kind`),用来把
   错误绑定到界面上对应的输入框。
3. **输入校验**——`encode` 会用 Ajv 按 schema 校验每一份输入。`useDefaults` 让 schema 同时充当报文
   模板(缺失字段自动补齐);`coerceTypes` 则容忍来自表单的字符串输入。字符串字段的 `contentEncoding`
   同时决定它的格式约束:`hex`/`ipv4`/`ipv6`/`mac` 字段带 `format: 'hex'|'ipv4'|'ipv6'|'mac'`,`bigint`
   字段带数字 `pattern`,公开的 schema 和编码校验器里都一样,所以 `'abcdefg'` 不会再被当成 IPv4 地址接受。
   `hex` 的值是偶数个十六进制数字(大小写均可)或空串 `''`;含空格、带 `0x` 前缀、有其他字符或位数为奇数
   都会被拒绝(在该字段路径上报 `must match format "hex"`),给 hex 字段传数字、转成十进制数字串后位数
   为奇数的也一样。用自己的 Ajv 按公开的 schema 校验时,需要同样注册这些 format。
4. **界面表单元数据**——自定义关键字(`label`、`hidden`、`contentEncoding`),加上 `enum`/`min`/`max`
   以及 `anyOf` + `const` 判别式,共同描述表单该如何渲染每个字段。数组项的各个变体都要求带判别字段
   (TCP 选项的 `option`、GOOSE `allData` 项的 `dataType`、Hop-by-Hop 选项的 `type`),所以一个项只按它
   指明的那个变体校验,不会被别的变体接受;没有具名变体的 TCP 选项写成 `{kind, data}`,不带 `option`;具名选项也不能带 `kind`。
   IEC 104 信息对象本身没有判别字段:帧 schema 的 `allOf` 里每种类型有一条标准(draft-07)的 `if`/`then`,
   按帧的 `messageTypeId` 选出变体,所以每个对象只按自己类型的变体校验(例如报在 `IOA[i].VTI`),
   `messageTypeId` 写成字符串也一样。另有三个可选注解告诉编辑器 `encode`
   如何对待某个字段(仅为注解,Ajv 不据此校验):
   - `readOnly: true`——encode 忽略该值,修改它永远不会改变编码字节(例如 HTTP `method`/`statusCode`、
     CMS `serviceDataDecoded` 这类从逐字节保留的字段解出、仅供展示的投影——真正的编码依据是那个逐字节
     字段;以及 encode 总是自行推导的值)。标在对象/数组上时覆盖其全部子孙字段。
   - `autoCalculated: true`——输入缺省该字段时,encode 会自动计算(长度、校验和、计数、偏移,或按下一层
     推断的分发字段);给出的任何值(包括 0)都按原样写入。例如 `ipv4.length`、`ipv4.checksum`、
     `tcp.hdrLen`、`ipv4.protocol`。给出的长度、计数或校验和与 encode 按实际写出的内容算出的值不同时,
     会在该字段路径上给一条 `warning`,保存前就能看到值已过时
     (`'Total Length 21 differs from 32, the value encode calculates for what is written; written as given'`),
     并带 `code: 'GIVEN_DIFFERS'`,两个值放在 `given` 和 `calculated` 里(数字,或与字段一致的 hex / 文本字符串;
     不会是 bigint)。
     协议允许的、不同于计算值的取值不提示(IPv4 上 UDP 校验和为 0、RSVP 校验和为 0 等);IPv4 分片承载的层也不检查
     (它的长度和校验和按整个数据报计)。TCP 上跨到下一段的 PDU 会提示:它的长度大于本帧携带的字节(`tcpContinuation: true`,message 末尾是
     `(over TCP, the rest may follow in the next segment)`)。显式给出的
     分发字段(`etherType`、`protocol`、`nxt`、`protocolType`)也不提示:与下一层不符的由 `checkConsistency()` 报告。
   - `byteAlignment: N`——encode 会用 0 把该字段补齐到 N 字节的整数倍,例如 `ipv4.options`(4)、
     `tcp.options`(4)。

### 解码永不失败,错误只累积不抛出

畸形报文本身就是合法输入。某个字段的字节被截断或取值非法时,会通过 `recordError()` 记录一条错误(即该
层 `errors` 上的一条 `{id, path, message, severity}`),并把值收敛到一个尽力而为的结果——而不是抛异常。
因此解码总能返回一份完整的、尽力而为的分层结果,外加一份用字段路径定位的错误清单,供界面高亮问题。解码
返回的任何结果 `encode` 都能接受,并且无论报文是否畸形,都能逐字节写回抓到的原样。协议头会把字段没有建模的
内容原样保留(见"保留抓包里的编码形式");某一层仍然无法复原自己的字节时(IHL 为 0 的 IPv4、被截断的头部、
字段会重新计算的长度),解码会在任一层记了错误时试编码一次,从第一个写不回原样的层开始全部留给 `raw`。
这层 `raw` 的错误会说明它替换了哪个协议头、原因是什么(`'GENEVE could not hold these bytes, kept as raw:
optLen: Option region of 252 octets runs past the 84 present'`)。所以"读取 → 编辑 → 重新写出"不会卡住,
也不会改动你没有编辑的字节。

`severity` 给每条错误分级:解码错误一律是 `error`;编码时,没填的字段(`'Not Found'`)用了默认值,或是协议允许
不出现、因而不写出的,是 `info`,编码器调整或标记过、但仍然写出的值(超范围被钳位、IPv4 version 不是 4、没有 IP 层
算不了校验和)是 `warning`,无法按给定值编码的(内部异常、TLS 告警级别这类不认识的名称)是 `error`。

`encode()` 返回的 `errors` 每一项用 `layerIndex` 标出所属的层,即它在输入数组里的下标(与 `CodecSchemaValidateError`
的 `layerIndex` 相同),所以同一协议的两层(VXLAN 帧里内外两层 UDP)能分开;所有层编码完后才记录的问题(校验和等)
也带。解码结果里,每层的问题本来就在该层里。`code` 给出有类别的问题的类别,调用方不必匹配 `message`(措辞可能会改,
改动会写进 CHANGELOG);其他问题没有 `code`:

| code | 问题 |
| --- | --- |
| `NOT_FOUND` | message 为 `'Not Found'`:编码输入里没填的字段,或解码时字节里没有的字段 |
| `GIVEN_DIFFERS` | 给出的长度、计数或校验和与 encode 算出的值不同(`given`、`calculated`、`tcpContinuation`) |
| `REQUIRED_LEFT_OUT` | 协议要求有、但编码输入没填因而没写出的字段:GOOSE `goosePdu` 的字段(`gocbRef`、`timeAllowedtoLive`、`datSet`、`t`、`stNum`、`sqNum`、`confRev`、`allData`;抓包里本来就没有 `numDatSetEntries` 时它也是),SV ASDU 的字段(`svID`、`smpCnt`、`confRev`、`smpSynch`、`sample`) |
| `NO_OCTETS` | 编码输入里一个没写出任何字节的层(例如没有标签项的 MPLS),解码找不到它 |
| `UNKNOWN_PROTOCOL` | 编码输入的 id 不对应任何编解码器 |
| `EXCEPTION` | 字段的解码或编码抛了异常(`'Decode error: …'`、`'Encode error: …'`) |

没填的字段要么被补上(默认值或 encode 算出的值),这一层能原样解回;要么 encode 说明为什么不能:上面的 GOOSE、SV
字段(抓包里本来就缺的,重新编码仍按抓包写出)、没有 ASDU 的 savPdu、与 `messageType` 矛盾的 SOCKS4 `version`(不填时
跟随它)、RFC 3416 PDU 类型下的 SNMP PDU Body、正文不是启动消息的 PostgreSQL 启动消息、解码不认的 ISO Session SPDU
Identifier。GOOSE `numDatSetEntries` 不填时是写出的 `allData` 项数;IEC 61850-8-1 允许不出现的 `goID`、`simulation`、
`ndsCom` 不填时不写出,解码没有它们的 goosePdu 也不报错。

唯一刻意的快速失败,是 `encode` 入口处的校验:先是 Ajv 形状校验,再是协议头声明的、schema 表达不了的规则
(IPv6 Hop-by-Hop 选项必须装得进 8 位长度字段允许的 2048 字节首部,这类失败的 `keyword` 是 `maxHeaderLength`)。
它抛出的 `CodecSchemaValidateError` 会指明是哪一项
输入:`layerId` 和 `layerIndex`(在 `encode` 数组里的位置)、`path`(与 `errors[].path` 同样的点分形式),
以及 `errors`(Ajv 的原始错误对象);`message` 是最具体那一条失败的 Ajv 信息,只有两种情况例外:判别字段的值不对时,
列出各变体接受的值(`must be one of 'EOL', 'NOP', …`);变体里不该有的属性(声明为 `{not: {}}`,如具名 TCP 选项的 `kind`),报 `must not be present`。

```ts
try {
  await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: 'abc'}}])
} catch (e) {
  if (e instanceof CodecSchemaValidateError) e.layerId + '.' + e.path   // 'ipv4.sip'
}
```

### RawData 兜底

解码会遍历整个报文,对每一层在当前偏移处选出第一个 demux 值或内容特征匹配的协议头,解出后前移偏移并
递归,直到把报文消费完。`RawData` 是被强制放在最后的兜底项,且永远匹配成功,所以无法识别或畸形的尾部
字节会直接变成一层 `raw`,解码绝不会走进死胡同。

### 填充与尾部数据

IPv4(Total Length)、IPv6(Payload Length)、Ethernet / 802.1Q 的 802.3 长度以及 GOOSE / SV 的 Length
会限定各自所承载载荷的范围,Ethernet/IPv4 的 ARP 报文在 28 字节处结束。超出这个范围的字节(补齐到 60 字节最小帧的以太网填充,或设备附加的尾部数据)不会交给上层,而是在层
列表末尾单独成为一层 `trailer`(`{data: '<hex>'}`,`protocol: false`)。长度为 0、比实际抓到的字节还长、
或者比自身头部还短时,不做限定。编码时 `trailer` 的字节在其他所有层、以及所有自动计算的长度和校验和之后
才写入,所以不填的长度和校验和不会把它算进去;自己构造报文时追加 `{id: 'trailer', data: {data: '0000…'}}`
即可补齐填充。

### 保留抓包里的编码形式

同一个值在协议里有多种字节写法时,解码会记下抓包实际用的那种,重新编码时照样写出。GOOSE 会把非最简的
BER 长度形式和 INTEGER 宽度记在隐藏的 `encoding` 节点里(`goosePdu` 和每个 `allData` 项上都有);编码时
只要值还放得下就沿用,放不下就退回最简形式;不带这些节点的树按最简形式编码。编码器本来会写成别的样子的内容
——写成 FF 的 BOOLEAN TRUE(BER 允许任意非 0 字节,`simulation`、`ndsCom` 和数据项都一样)、空的 INTEGER 或
BIT STRING、1 字节的 CODED-ENUM、不是 8 字节的 TimeStamp——也记在这里,值没变就原样写回;字符串按给定的写出,
为空或超过 IEC 61850-8-1 表 8 的长度也照写(记一条 warning)。LDAP、SNMP 和 SV 同样保留长形式长度(Active Directory
的每条 LDAP 消息都是 `30 84 …`),SNMPv3 把 `msgVersion` 之后的全部内容原样保留在 `v3Message`,GTP-U 的备用标志位、
IEC 104 的保留位这类字段只在置位时出现(隐藏)。BER 无法严格解析的 GOOSE / SV
PDU 整体保留为 `raw`(并记一条错误),不再解一半。GOOSE 不按字段解码的 `allData` 项类型(binary-time、bcd、
mMSString、array 等)保留为 `{dataType: 'Unknown', tag: '<标识字节 hex>', value: '<内容 hex>'}`,Structure
里嵌套的项也一样,所以能原样写回,也能按 hex 修改。其 tag 字节按给出的写;tag 不是单个完整的 BER 标识符
(`0102`、`1f`),或构造类型的 tag 配上不是 BER 元素序列的 value 时,会给一条 warning,因为这一项解不回给出的样子。
DNS(mDNS、LLMNR、NBNS)名字的线上字节(含压缩指针)保留在隐藏的 `raw` 里,只在它仍表示 `value` 时照写;
改过的名字按 `value` 不压缩写出。加密发送的内容整段保留,不再当明文解:长度不是 2 的 TLS Alert 记录为
`encryptedAlert`,同一段里 ChangeCipherSpec 之后的 TLS Handshake 记录(或内容读不成握手消息的记录)为
`encryptedMessage`,设了加密位的 IKEv1 报文为 `encryptedPayloads`。

### 声明式外壳与命令式内核

`PROTOCOL_SCHEMA` 是剥离了闭包之后的 schema(通过 `JSON.parse(JSON.stringify())` 往返——JSON 序列化
会丢弃函数,这正是刻意划出的边界)。剥离后剩下的是纯粹、可序列化的 JSON Schema,可以直接下发给前端去
驱动表单;而字节偏移、位字段、TLV/BER 解析这些则留在闭包里。新增字段时请守住这条分界:表单需要的东西
必须是可序列化的 schema,过程性的东西一律放进闭包。

### 跨层修正走 post handler

长度字段和校验和往往依赖其他层稍后才最终确定的字节。协议头会为这类修正注册带优先级的 post
encode/decode 处理器;报文级的 post encode 处理器按后进先出执行(外层依赖内层最终生成的字节),post
decode 处理器按先进先出执行(内层语义依赖外层上下文,例如 TCP 校验和需要 IPv4 的地址)。

### 自定义与新增协议头

`new Codec(customCodecs)` 接受一组协议头类。自定义类会替换掉 `PROTOCOL_ID` 相同的内置协议头;id 全新
的类则被追加进来。若要新增一个内置协议,实现一个 `BaseHeader` 子类,并在 `PacketHeaders.ts` 中注册
(同时从包的入口文件里重新导出)。

### 编辑器辅助方法

除 `decode`/`encode` 之外,`Codec` 还在同一次解码之上提供若干只读投影,用来搭建编辑器界面:
`dissect(packet)` 返回一棵字段树,每个字段都标注了它占据的精确字节区间、标签,以及错误/正常的严重级别
(类似 Wireshark 的字节到字段视图);`summary(decoded)` 渲染出一行描述(相当于 Wireshark 的 Info 列);
`allowedNextLayers`、`childDiscriminator` 和 `checkConsistency` 则描述并校验哪一层可以接在哪一层之后。

`allowedNextLayers(parent)` 列出每个可接的下一层,以及要在上一层设置的 `{field, value}`,解码才会走到它。
靠自身内容识别的协议(802.3 帧后的 LLC、TPKT 后的 COTP、COTP 后的 S7comm / ISO-Session / RDP、
ISO-Session 后的 MMS、RTPS、BitTorrent、VXLAN 里的以太网、GTP-U G-PDU 里的 IPv4 / IPv6、同一 TCP 段里前后相接的
TLS 记录和 IEC 104 报文)也会列出——协议头用 `heuristicParents` 声明——通常区分字段为 `null`(无需设置),或给出
它需要的上一层取值(RDP 需要 COTP `pduType` 为 0xE0;GRE、GENEVE 里的以太网需要 `protocolType` 为 6558;GTP-U 里的
IP 需要 `msgType` 为 255,即 G-PDU)。上一层没填这个字段、而下一个输入层就是该协议时,encode 会填上。按上一层识别的
协议头在 `match()` 里读的是同一份声明,所以列表与解码一致:夹具解码出的每一对相邻层都在列表里。一个协议在同一命名空间有多个键时
(SMB1、SMB2 的 TCP 445 和 139),给出它自己声明在最前面的那个。139 端口上携带 SMB 头的 NetBIOS 会话消息解码为
`smb1` / `smb2`,和 445 上一样包含那 4 个字节;其他 NBSS PDU 仍是 `nbss`。列出的每一层从零添加后重新打开时都仍是这一层:签名字段
默认就是协议常量,自由格式的报文默认是一条最小的合法报文(HTTP 请求行、STOMP 的 CONNECT 帧、LLDP 的必选 TLV、
MPLS 的一个标签项、SSH 的标识行、ARP 请求、带一个数据集条目的 GOOSE 报文、带一个 ASDU 的 SV 报文……),
按 EtherType 识别的协议在所有带 EtherType 的父层下都能识别(802.1Q、HSR、SNAP、GRE、GENEVE)。这样新建的每一层,
编码没有 warning,解码没有 error。

只承载在一种 IP 版本上的协议——IPv4 上的 ICMP,IPv6 上的 ICMPv6、OSPFv3 和 IPv6 Hop-by-Hop 头——只在对应版本下
列出(Hop-by-Hop 只在 `ipv6` 的正下方列出)。像 AH 这种本身看不出下面是哪个 IP 版本的层,可以把它下面的各层传进来:
`allowedNextLayers('ah', {ancestors: ['eth', 'ipv4']})`(`childDiscriminator` 也接受同样的参数);不传时两个
版本的协议都会列出。Sercos III 的 MST CRC 覆盖它所在帧的 MAC 地址,所以只在以太网、802.1Q、HSR、SNAP 下列出,
不在 GRE、GENEVE 下列出(在那里仍能解码;编码算不出 CRC,会给提示)。在标签或 SNAP 下,CRC 按帧的目的地址、
源地址、EtherType 88CD 和报文类型、相位两个字节计算,不含标签:即交换机或 RedBox 去掉标签后报文应带的 CRC。
Sercos III 规范没有描述带标签的报文,这是本编解码器的取法。`checkConsistency(layers)` 接受解码结果或编码输入,
每个问题带 `kind`:`'discriminator'` 表示上一层的分发字段指向的不是后面这一层(或不是按内容识别的下一层所需的取值:
以太网前的 GRE `protocolType` 不是 6558、IP 前的 GTP-U `msgType` 不是 255),`'carrier'` 表示这一层放在了它不支持的
IP 版本上(例如 IPv4 上的 OSPFv3)、Hop-by-Hop 没有紧跟在 IPv6 头后面,或 Sercos III 不在自己的以太网帧内。

## 内置协议头

默认注册了 191 个头:189 个协议,加上 `raw`(强制兜底)和 `trailer`(超出该层自身长度的字节)。向 `new Codec(customCodecs)` 传入自定义类可覆盖同 id 的内置头或新增协议头。

| id               | name                                                |
| ---------------- | --------------------------------------------------- |
| `adsams`         | Beckhoff ADS/AMS                                    |
| `ah`             | IP Authentication Header                            |
| `amqp`           | AMQP 0-9-1                                          |
| `arp`            | Address Resolution Protocol                         |
| `babel`          | Babel Routing Protocol                              |
| `bacnet`         | BACnet/IP                                           |
| `bfd`            | Bidirectional Forwarding Detection                  |
| `bgp`            | Border Gateway Protocol                             |
| `bittorrent`     | BitTorrent Peer Wire Protocol                       |
| `bsap`           | Bristol/Emerson BSAP over IP                        |
| `c37118`         | IEEE C37.118 Synchrophasor                          |
| `capwap`         | Control And Provisioning of Wireless Access Points  |
| `cdp`            | Cisco Discovery Protocol                            |
| `cms`            | CMS (China Substation Communication, DL/T 2811)     |
| `coap`           | Constrained Application Protocol                    |
| `codesys`        | CODESYS V3                                          |
| `collectd`       | collectd Network Protocol                           |
| `cotp`           | COTP                                                |
| `cql`            | Cassandra CQL                                       |
| `dccp`           | Datagram Congestion Control Protocol                |
| `dhcp`           | Dynamic Host Configuration Protocol                 |
| `dhcpfo`         | DHCP Failover                                       |
| `dhcpv6`         | Dynamic Host Configuration Protocol for IPv6        |
| `diameter`       | Diameter                                            |
| `dnp3`           | Distributed Network Protocol 3                      |
| `dns`            | Domain Name System                                  |
| `dtls`           | Datagram Transport Layer Security                   |
| `eapol`          | EAP over LAN                                        |
| `ecat`           | EtherCAT                                            |
| `eigrp`          | Enhanced Interior Gateway Routing Protocol          |
| `elasticsearch`  | Elasticsearch Transport                             |
| `enip`           | EtherNet/IP                                         |
| `esp`            | IP Encapsulating Security Payload                   |
| `eth`            | Ethernet II                                         |
| `fcoe`           | Fibre Channel over Ethernet                         |
| `ffhse`          | FOUNDATION Fieldbus HSE                             |
| `finger`         | Finger                                              |
| `fins`           | OMRON FINS                                          |
| `ftp`            | File Transfer Protocol                              |
| `gelf`           | Graylog Extended Log Format                         |
| `geneve`         | Generic Network Virtualization Encapsulation        |
| `gesrtp`         | GE-SRTP                                             |
| `git`            | Git Smart Protocol                                  |
| `glbp`           | Gateway Load Balancing Protocol                     |
| `goose`          | IEC61850 GOOSE                                      |
| `gopher`         | Internet Gopher Protocol                            |
| `gre`            | Generic Routing Encapsulation                       |
| `gtp`            | GPRS Tunnelling Protocol, User plane                |
| `gtpv2`          | GPRS Tunnelling Protocol version 2, Control plane   |
| `hartip`         | HART-IP                                             |
| `hsr`            | High-availability Seamless Redundancy               |
| `hsrp`           | Hot Standby Router Protocol                         |
| `http`           | Hypertext Transfer Protocol                         |
| `http2`          | Hypertext Transfer Protocol 2                       |
| `iax2`           | Inter-Asterisk eXchange v2                          |
| `icmp`           | Internet Control Message Protocol                   |
| `icmpv6`         | Internet Control Message Protocol v6                |
| `ident`          | Identification Protocol                             |
| `IEC104_I_Frame` | IEC 60870-5-104                                     |
| `IEC104_S_Frame` | IEC 60870-5-104                                     |
| `IEC104_U_Frame` | IEC 60870-5-104                                     |
| `igmp`           | Internet Group Management Protocol                  |
| `imap`           | Internet Message Access Protocol                    |
| `ipfix`          | IP Flow Information Export                          |
| `ipv4`           | Internet Protocol Version 4                         |
| `ipv6`           | Internet Protocol Version 6                         |
| `ipv6-hopopt`    | IPv6 Hop-by-Hop Option                              |
| `irc`            | Internet Relay Chat                                 |
| `isakmp`         | ISAKMP/IKE                                          |
| `iscsi`          | Internet Small Computer Systems Interface           |
| `isis`           | Intermediate System to Intermediate System          |
| `iso-session`    | ISO Session                                         |
| `kafka`          | Kafka                                               |
| `kerberos`       | Kerberos                                            |
| `knxnetip`       | KNXnet/IP                                           |
| `l2tp`           | Layer Two Tunneling Protocol                        |
| `lacp`           | Link Aggregation Control Protocol                   |
| `ldap`           | LDAP                                                |
| `ldp`            | Label Distribution Protocol                         |
| `lisp`           | Locator/ID Separation Protocol                      |
| `llc`            | Logical Link Control                                |
| `lldp`           | Link Layer Discovery Protocol                       |
| `llmnr`          | Link-Local Multicast Name Resolution                |
| `lpd`            | Line Printer Daemon Protocol                        |
| `macsec`         | MAC Security                                        |
| `marker`         | Link Aggregation Marker Protocol                    |
| `mdns`           | Multicast DNS                                       |
| `megaco`         | Media Gateway Control Protocol (H.248/Megaco)       |
| `memcached`      | Memcached                                           |
| `mgcp`           | Media Gateway Control Protocol                      |
| `mms`            | Manufacturing Message Specification                 |
| `modbus`         | Modbus/TCP                                          |
| `modbusudp`      | Modbus/UDP                                          |
| `mongodb`        | MongoDB Wire Protocol                               |
| `mpls`           | Multiprotocol Label Switching                       |
| `mqtt`           | MQTT                                                |
| `mqttsn`         | MQTT for Sensor Networks                            |
| `mysql`          | MySQL Protocol                                      |
| `nats`           | NATS Client Protocol                                |
| `nbds`           | NetBIOS Datagram Service                            |
| `nbns`           | NetBIOS Name Service                                |
| `nbss`           | NetBIOS Session Service                             |
| `netflow5`       | NetFlow v5                                          |
| `nfs`            | Network File System                                 |
| `nhrp`           | NBMA Next Hop Resolution Protocol                   |
| `nntp`           | Network News Transfer Protocol                      |
| `ntp`            | Network Time Protocol                               |
| `olsr`           | Optimized Link State Routing                        |
| `opcua`          | OPC UA Connection Protocol                          |
| `opcua-pubsub`   | OPC UA PubSub                                       |
| `openflow`       | OpenFlow                                            |
| `openvpn`        | OpenVPN Protocol                                    |
| `ospf`           | Open Shortest Path First                            |
| `ospfv3`         | Open Shortest Path First version 3                  |
| `pcworx`         | PCWorx                                              |
| `pgsql`          | PostgreSQL Protocol                                 |
| `pim`            | Protocol Independent Multicast                      |
| `pnio`           | PROFINET Real-Time                                  |
| `pop3`           | Post Office Protocol v3                             |
| `powerlink`      | Ethernet POWERLINK                                  |
| `pppoe-disc`     | PPP-over-Ethernet Discovery                         |
| `pppoe-sess`     | PPP-over-Ethernet Session                           |
| `pptp`           | Point-to-Point Tunnelling Protocol                  |
| `ptp`            | Precision Time Protocol                             |
| `quic`           | QUIC Transport                                      |
| `r-session`      | IEC 61850-90-5 Session                              |
| `radius`         | Remote Authentication Dial-In User Service          |
| `raw`            | Raw Data                                            |
| `rdp`            | Remote Desktop Protocol                             |
| `redis`          | Redis Serialization Protocol                        |
| `rfb`            | RFB (VNC)                                           |
| `rip`            | Routing Information Protocol                        |
| `ripng`          | RIP for IPv6                                        |
| `rlogin`         | Rlogin                                              |
| `rmcp`           | Remote Management Control Protocol                  |
| `rsvp`           | Resource ReSerVation Protocol                       |
| `rsync`          | Rsync Daemon Protocol                               |
| `rtcp`           | RTP Control Protocol                                |
| `rtp`            | Real-time Transport Protocol                        |
| `rtps`           | Real-Time Publish-Subscribe Wire Protocol           |
| `rtsp`           | Real Time Streaming Protocol                        |
| `s7comm`         | S7 Communication                                    |
| `sctp`           | Stream Control Transmission Protocol                |
| `sercos3`        | Sercos III                                          |
| `sflow`          | sFlow v5                                            |
| `sip`            | Session Initiation Protocol                         |
| `skinny`         | Skinny Client Control Protocol                      |
| `slmp`           | SeamLess Message Protocol                           |
| `slp`            | Service Location Protocol                           |
| `slpv1`          | Service Location Protocol Version 1                 |
| `smb1`           | SMB1                                                |
| `smb2`           | SMB2                                                |
| `smpp`           | Short Message Peer-to-Peer                          |
| `smtp`           | Simple Mail Transfer Protocol                       |
| `snap`           | Sub-Network Access Protocol                         |
| `snmp`           | Simple Network Management Protocol                  |
| `socks4`         | SOCKS4                                              |
| `socks5`         | SOCKS5                                              |
| `ssdp`           | Simple Service Discovery Protocol                   |
| `ssh`            | SSH                                                 |
| `statsd`         | StatsD Metrics Protocol                             |
| `stomp`          | Simple Text Oriented Messaging Protocol             |
| `stp`            | Spanning Tree Protocol                              |
| `stun`           | Session Traversal Utilities for NAT                 |
| `sunrpc`         | ONC RPC                                             |
| `sv`             | IEC61850 Sampled Values                             |
| `syslog`         | Syslog                                              |
| `tacacs`         | TACACS+                                             |
| `tcp`            | Transmission Control Protocol                       |
| `telnet`         | Telnet                                              |
| `teredo`         | Teredo IPv6 over UDP tunneling                      |
| `tftp`           | Trivial File Transfer Protocol                      |
| `timeproto`      | Time Protocol                                       |
| `tls-alert`      | Transport Layer Security(Alert Protocol)            |
| `tls-appdata`    | Transport Layer Security(Application Data Protocol) |
| `tls-ccsp`       | Transport Layer Security(ChangeCipherSpec Protocol) |
| `tls-handshake`  | Transport Layer Security(Handshake Protocol)        |
| `tls-heartbeat`  | Transport Layer Security(Heartbeat Protocol)        |
| `tpkt`           | TPKT                                                |
| `trailer`        | Trailer                                             |
| `udp`            | User Datagram Protocol                              |
| `vlan`           | 802.1Q Virtual LAN                                  |
| `vrrp`           | Virtual Router Redundancy Protocol                  |
| `vxlan`          | Virtual eXtensible Local Area Network               |
| `wccp`           | Web Cache Communication Protocol                    |
| `whois`          | WHOIS                                               |
| `wireguard`      | WireGuard                                           |
| `wol`            | Wake-on-LAN                                         |
| `wsdiscovery`    | Web Services Dynamic Discovery                      |
| `xmpp`           | Extensible Messaging and Presence Protocol          |
| `zabbix`         | Zabbix Protocol                                     |

## 许可证

MIT
