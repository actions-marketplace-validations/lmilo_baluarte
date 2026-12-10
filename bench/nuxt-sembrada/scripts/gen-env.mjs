import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const raiz = join(dirname(fileURLToPath(import.meta.url)), '..')
const destino = join(raiz, '.env')

if (existsSync(destino)) {
  console.log('El archivo de entorno ya existe; no se toca.')
  process.exit(0)
}

const rand = () => randomBytes(12).toString('hex')
const adminPw = rand()
const appPw = rand()

let texto = readFileSync(join(raiz, '.env.example'), 'utf8')
const puerto = process.env.DB_PORT || '55432'
texto = texto
  .replace('POSTGRES_PASSWORD=QA-cambia-esto', `POSTGRES_PASSWORD=${adminPw}`)
  .replace('APP_DB_PASSWORD=QA-cambia-esto-tambien', `APP_DB_PASSWORD=${appPw}`)
  .replace(/^DATABASE_URL=.*$/m, `DATABASE_URL=postgres://facturin_app:${appPw}@localhost:${puerto}/facturin`)
  .replace(/^DB_ADMIN_URL=.*$/m, `DB_ADMIN_URL=postgres://facturin:${adminPw}@localhost:${puerto}/facturin`)
  .replace(/^DB_PORT=.*$/m, `DB_PORT=${puerto}`)

writeFileSync(destino, texto, { mode: 0o600 })
console.log('Archivo de entorno generado con contraseñas aleatorias de BD (no se versiona).')
