/**
 * A parent a content-heuristic header can follow (BaseHeader.heuristicParents): the parent layer id,
 * optionally with the parent field value the child needs (e.g. RDP needs COTP pduType 0xE0, a
 * Connection Request) — reported by allowedNextLayers() as that child's discriminator, and set by encode
 * when the parent leaves that field out. `required`: decode reads the child after this parent only with
 * that value (its match() checks it: Ethernet after GRE needs Protocol Type 6558), so checkConsistency()
 * reports another one.
 */
export type HeuristicParent = string | {parent: string, discriminator: {field: string, value: string | number}, required?: boolean}

/**
 * A layer that may follow a given parent layer in the editor's "add next layer" menu. `discriminator`
 * tells the caller which parent field to set (and to what) so decode would route to this layer;
 * it is null when there is no parent field to set: RawData (which may follow any layer), and children
 * recognized by their own content or by a value encode derives (LLC after eth, COTP after TPKT, …).
 */
export type NextLayer = {
    id: string
    name: string
    discriminator: {field: string, value: string | number} | null
}

/**
 * A parent / child pair that will not decode back as given. Surfaced by the editor as a warning; never
 * blocks encoding — a lying packet is a valid crafted packet. `kind` says why:
 * - 'discriminator': the parent's discriminator field does not point at the child that follows it (e.g.
 *   eth.etherType=0x86dd "IPv6" but the next layer is IPv4). `suggestion` is the {field,value} that would
 *   align the parent with the child, or null when the child is not reachable from that parent at all.
 * - 'carrier': the child runs over one IP version only and the nearest IP layer beneath is the other one
 *   or missing (OSPFv3 over IPv4), or it must directly follow its IP header and does not (IPv6 Hop-by-Hop
 *   after AH). `field` / `actual` are the parent's discriminator as given ('' when it has none) and
 *   `suggestion` is null: no parent value fixes it.
 */
export type ConsistencyIssue = {
    index: number
    parentId: string
    childId: string
    field: string
    actual: string | number
    suggestion: {field: string, value: string | number} | null
    message: string
    kind?: 'discriminator' | 'carrier'
}
