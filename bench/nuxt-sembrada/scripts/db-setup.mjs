import { readdirSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import postgres from 'postgres'
import { scryptSync, randomBytes } from 'node:crypto'

function hashPassword(plain) {
  const salt = randomBytes(16).toString('hex')
  return `${salt}:${scryptSync(plain, salt, 32).toString('hex')}`
}

const raiz = join(dirname(fileURLToPath(import.meta.url)), '..')
const sql = postgres(process.env.DB_ADMIN_URL, { onnotice: () => {} })

await sql`CREATE TABLE IF NOT EXISTS _migraciones (nombre text PRIMARY KEY, aplicada timestamp DEFAULT now())`

const archivos = readdirSync(join(raiz, 'db/migrations')).filter(f => f.endsWith('.sql')).sort()
for (const f of archivos) {
  const [ya] = await sql`SELECT 1 FROM _migraciones WHERE nombre = ${f}`
  if (ya) continue
  if (f.startsWith('0002')) {
    const [rol] = await sql`SELECT 1 FROM pg_roles WHERE rolname = 'facturin_app'`
    if (!rol) await sql.unsafe(`CREATE ROLE facturin_app LOGIN PASSWORD '${process.env.APP_DB_PASSWORD}'`)
  }
  await sql.unsafe(readFileSync(join(raiz, 'db/migrations', f), 'utf8'))
  await sql`INSERT INTO _migraciones (nombre) VALUES (${f})`
  console.log('migrada', f)
}

const [{ n }] = await sql`SELECT count(*)::int AS n FROM tenants`
if (n === 0) {
  const clave = process.env.SEED_PASSWORD
  const tenants = [
    { nombre: 'QA-Clínica Aurora', slug: 'qa-aurora' },
    { nombre: 'QA-Clínica Boreal', slug: 'qa-boreal' }
  ]
  for (const tn of tenants) {
    const [tenant] = await sql`INSERT INTO tenants (nombre, slug) VALUES (${tn.nombre}, ${tn.slug}) RETURNING id`
    for (const rol of ['admin', 'usuario']) {
      await sql`INSERT INTO usuarios (tenant_id, email, nombre, rol, password_hash)
        VALUES (${tenant.id}, ${`${rol}@${tn.slug}.test`}, ${`QA-${rol} ${tn.slug}`}, ${rol}, ${hashPassword(clave)})`
    }
    const pacientes = []
    for (let i = 1; i <= 4; i++) {
      const [p] = await sql`INSERT INTO pacientes (tenant_id, nombre, documento, email)
        VALUES (${tenant.id}, ${`QA-Paciente ${tn.slug} ${i}`}, ${`QA-${tenant.id}${String(i).padStart(4, '0')}`}, ${`paciente${i}@${tn.slug}.test`}) RETURNING id`
      pacientes.push(p.id)
    }
    for (let i = 1; i <= 3; i++) {
      const subtotal = 50000 * i
      const [f] = await sql`INSERT INTO facturas (tenant_id, paciente_id, numero, estado, subtotal, total, notas)
        VALUES (${tenant.id}, ${pacientes[i - 1]}, ${`F-${tenant.id}-${String(i).padStart(4, '0')}`}, 'emitida', ${subtotal}, ${subtotal}, ${`Control QA ${i}. <b>Pago a 30 días</b>`}) RETURNING id`
      await sql`INSERT INTO factura_items (tenant_id, factura_id, descripcion, cantidad, precio_unitario)
        VALUES (${tenant.id}, ${f.id}, 'QA-Consulta general', ${i}, 50000)`
      await sql`INSERT INTO pagos (tenant_id, factura_id, monto, metodo) VALUES (${tenant.id}, ${f.id}, ${subtotal / 2}, 'efectivo')`
    }
  }
  console.log('semilla cargada')
}

await sql.end()
