import { eq, sql } from 'drizzle-orm'

const ORDEN: Record<string, string> = { numero: 'numero', total: 'total', fecha: 'creado_en' }

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const col = ORDEN[String(getQuery(event).orden)] ?? 'id'
  return db.select().from(t.facturas).where(eq(t.facturas.tenantId, u.tenantId)).orderBy(sql.raw(`${col} DESC`))
})
