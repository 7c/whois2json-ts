/**
 * Normalised RDAP error categories.
 *
 * The `rdap` library throws plain Errors with descriptive messages. We classify
 * them so the dispatcher can decide: a NotFound means the domain is free (a real
 * answer), a NoServer means "this TLD has no RDAP — fall back to WHOIS", and a
 * Transient (timeout / 429 / 5xx) also warrants a WHOIS fallback.
 */

export class RdapNotFoundError extends Error {
    constructor(public readonly query: string, message?: string) {
        super(message ?? `RDAP resource not found: ${query}`)
        this.name = 'RdapNotFoundError'
    }
}

export class RdapNoServerError extends Error {
    constructor(public readonly query: string, message?: string) {
        super(message ?? `No RDAP server for: ${query}`)
        this.name = 'RdapNoServerError'
    }
}

export class RdapTransientError extends Error {
    constructor(public readonly query: string, message?: string) {
        super(message ?? `Transient RDAP failure: ${query}`)
        this.name = 'RdapTransientError'
    }
}

export class RdapRateLimitError extends RdapTransientError {
    public readonly rawBody: string
    public readonly retryAfter?: number
    constructor(query: string, message?: string, rawBody = '', retryAfter?: number) {
        super(query, message ?? `RDAP rate limited (HTTP 429): ${query}`)
        this.name = 'RdapRateLimitError'
        this.rawBody = rawBody
        this.retryAfter = retryAfter
    }
}

/**
 * Classify an unknown thrown value from the rdap library into one of our typed
 * errors. Matching is by message text since the library does not expose a stable
 * status code on the thrown error.
 */
export function classifyRdapError(query: string, err: unknown): Error {
    if (err instanceof RdapTransientError || err instanceof RdapNoServerError || err instanceof RdapNotFoundError) {
        return err
    }
    const msg = err instanceof Error ? err.message : String(err)
    const lower = msg.toLowerCase()

    if (/not found|404|does not exist|no such domain/.test(lower)) {
        return new RdapNotFoundError(query, msg)
    }
    if (/no rdap server|no rdap|bootstrap.*not found|unknown tld/.test(lower)) {
        return new RdapNoServerError(query, msg)
    }
    if (/rate limit|429|timeout|timed out|econn|socket|5\d\d|temporar|network/.test(lower)) {
        return new RdapTransientError(query, msg)
    }
    // Unknown failures are treated as transient so the caller can fall back safely.
    return new RdapTransientError(query, msg)
}
