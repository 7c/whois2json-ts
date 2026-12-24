/**
 * Generic RDAP IP-network → WhoisResultIpNetwork mapper.
 */
import type { RdapIpNetwork, RdapEvent } from 'rdap'
import { RdapTimelineEvent, WhoisResultIpNetwork } from '../parsers/root'
import { toContact } from './vcard'

function toEvents(events: RdapEvent[] | undefined): RdapTimelineEvent[] {
    return (events ?? []).map((e) => {
        const d = e.eventDate ? new Date(e.eventDate) : null
        return new RdapTimelineEvent(e.eventAction, d && !isNaN(d.getTime()) ? d : null)
    })
}

export function mapRdapIp(query: string, rdap: RdapIpNetwork, time: Date): WhoisResultIpNetwork {
    // RDAP IP networks may carry a CIDR via the cidr0_cidrs extension; expose if present.
    const cidr0 = (rdap as unknown as { cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }> }).cidr0_cidrs
    const cidr = cidr0?.[0]
        ? `${cidr0[0].v4prefix ?? cidr0[0].v6prefix ?? ''}/${cidr0[0].length ?? ''}`
        : null

    return new WhoisResultIpNetwork(
        query,
        time,
        rdap,
        rdap.handle ?? null,
        rdap.startAddress ?? null,
        rdap.endAddress ?? null,
        cidr,
        rdap.ipVersion ?? null,
        rdap.name ?? null,
        rdap.type ?? null,
        rdap.country ?? null,
        rdap.parentHandle ?? null,
        rdap.status ?? null,
        (rdap.entities ?? []).map(toContact),
        toEvents(rdap.events),
    )
}
