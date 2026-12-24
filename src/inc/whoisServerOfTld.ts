import { tldDetails } from 'whoisserver-world'


export function whoisServerOfTld(tld:string) {
    const tldData = tldDetails(tld)
    if (!tldData || !tldData.whoisServer || tldData.whoisServer.length === 0) 
            throw new Error(`TLD ${tld} not found`);
    return tldData.whoisServer[0];
}