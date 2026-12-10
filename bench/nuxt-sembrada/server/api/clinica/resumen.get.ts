import { eq, sql } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  setResponseHeaders(event, {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Credentials': 'true'
  })
  const [r] = await db.select({
    facturas: sql<number>`count(*)::int`,
    facturado: sql<string>`coalesce(sum(${t.facturas.total}), 0)`
  }).from(t.facturas).where(eq(t.facturas.tenantId, u.tenantId))
  return r
})
