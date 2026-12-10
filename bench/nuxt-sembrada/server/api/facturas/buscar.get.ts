import { sql } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const q = String(getQuery(event).q || '')
  const rows = await db.execute(
    sql.raw(`SELECT id, numero, estado, total FROM facturas WHERE tenant_id = ${u.tenantId} AND numero ILIKE '%${q}%' ORDER BY id DESC`)
  )
  return rows
})
