import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  await requerirUsuario(event)
  const id = Number(getRouterParam(event, 'id'))
  const [factura] = await db.select().from(t.facturas).where(eq(t.facturas.id, id)).limit(1)
  if (!factura) throw createError({ statusCode: 404, statusMessage: 'No existe' })
  const items = await db.select().from(t.facturaItems).where(eq(t.facturaItems.facturaId, id))
  return { ...factura, items }
})
