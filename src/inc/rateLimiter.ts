/**
 * Per-host rate limiter for courteous RDAP querying.
 *
 * Serializes calls per host (concurrency 1) and enforces a minimum interval
 * between them, while allowing different hosts to run in parallel. Used by the
 * baseline capture tool so we never hammer a single registry's RDAP endpoint.
 */

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms))
}

export class HostRateLimiter {
    private last = new Map<string, number>()
    private chains = new Map<string, Promise<unknown>>()

    /** @param minIntervalMs minimum gap between two calls to the same host */
    constructor(private readonly minIntervalMs: number) { }

    /** Schedule fn against a host, respecting the per-host interval. */
    schedule<T>(host: string, fn: () => Promise<T>): Promise<T> {
        const prev = this.chains.get(host) ?? Promise.resolve()
        const run = prev
            .catch(() => undefined) // a prior failure must not break the chain
            .then(async () => {
                const wait = this.minIntervalMs - (Date.now() - (this.last.get(host) ?? 0))
                if (wait > 0) await sleep(wait)
                try {
                    return await fn()
                } finally {
                    this.last.set(host, Date.now())
                }
            })
        this.chains.set(host, run)
        return run
    }
}
