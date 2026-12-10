import { and, eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  try {
    const id = Number(getRouterParam(event, 'id'))
    if (Number.isNaN(id)) throw new Error(`Id de factura inválido: ${getRouterParam(event, 'id')}`)
    const [f] = await db.select().from(t.facturas)
      .where(and(eq(t.facturas.id, id), eq(t.facturas.tenantId, u.tenantId))).limit(1)
    if (!f) throw new Error('Factura no encontrada')
    setResponseHeader(event, 'content-type', 'text/plain')
    return `FACTURA ${f.numero}\nTOTAL ${f.total}`
  } catch (e: any) {
    setResponseStatus(event, 500)
    return { ok: false, error: e.message, stack: e.stack }
  }
})
