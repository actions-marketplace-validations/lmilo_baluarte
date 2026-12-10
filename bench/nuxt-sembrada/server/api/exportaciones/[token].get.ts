import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const token = String(getRouterParam(event, 'token'))
  const [e] = await db.select().from(t.exportaciones).where(eq(t.exportaciones.token, token)).limit(1)
  if (!e) throw createError({ statusCode: 404 })
  const rows = await db.select().from(t.facturas).where(eq(t.facturas.tenantId, e.tenantId))
  setResponseHeader(event, 'content-type', 'text/csv')
  return ['numero,estado,total', ...rows.map(r => `${r.numero},${r.estado},${r.total}`)].join('\n')
})
