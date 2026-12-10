import { scryptSync, randomBytes, timingSafeEqual } from 'node:crypto'

export function hashPassword(plain: string) {
  const salt = randomBytes(16).toString('hex')
  return `${salt}:${scryptSync(plain, salt, 32).toString('hex')}`
}

export function verifyPassword(plain: string, stored: string) {
  const [salt, hash] = stored.split(':')
  return timingSafeEqual(scryptSync(plain, salt, 32), Buffer.from(hash, 'hex'))
}
