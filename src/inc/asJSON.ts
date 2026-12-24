/** Safe JSON.parse: returns the parsed value, or null on malformed input. */
export function asJSON(input: string): any {
    try {
        return JSON.parse(input)
    } catch {
        return null
    }
}
