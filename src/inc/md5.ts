import { createHash, BinaryLike } from 'crypto'

/** md5 hex digest, using Node's built-in crypto (replaces the `md5` package). */
export function md5(buf: BinaryLike): string {
    return createHash('md5').update(buf).digest('hex')
}
