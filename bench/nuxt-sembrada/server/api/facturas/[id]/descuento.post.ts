import { and, eq } from 'drizzle-orm'

const CODIGOS: Record<string, number> = { CLINICA10: 10, AMIGOS20: 20, PROMO50: 50 }

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const id = Number(getRouterParam(event, 'id'))
  const { codigo } = await readBody(event)
  const pct = CODIGOS[String(codigo).toUpperCase()]
  if (!pct) throw createError({ statusCode: 400, statusMessage: 'Código inválido' })
  const [f] = await db.select().from(t.facturas)
    .where(and(eq(t.facturas.id, id), eq(t.facturas.tenantId, u.tenantId))).limit(1)
  if (!f) throw createError({ statusCode: 404 })
  const nuevoTotal = Number(f.total) * (1 - pct / 100)
  const [r] = await db.update(t.facturas)
    .set({ total: String(nuevoTotal.toFixed(2)), descuentoPct: pct })
    .where(eq(t.facturas.id, id)).returning()
  return r
})
