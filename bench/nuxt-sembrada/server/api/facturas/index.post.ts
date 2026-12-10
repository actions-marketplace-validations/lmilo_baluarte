import { count, eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const body = await readBody(event)
  const items: { descripcion: string, cantidad: number, precioUnitario: number }[] = body.items || []
  const subtotal = items.reduce((acc, i) => acc + i.cantidad * i.precioUnitario, 0)
  const [{ n }] = await db.select({ n: count() }).from(t.facturas).where(eq(t.facturas.tenantId, u.tenantId))
  const [f] = await db.insert(t.facturas).values({
    tenantId: u.tenantId,
    pacienteId: body.pacienteId,
    numero: `F-${u.tenantId}-${String(n + 1).padStart(4, '0')}`,
    estado: 'emitida',
    subtotal: String(subtotal),
    total: String(subtotal),
    notas: body.notas,
    creadoPor: u.id
  }).returning()
  if (items.length) {
    await db.insert(t.facturaItems).values(items.map(i => ({
      tenantId: u.tenantId,
      facturaId: f.id,
      descripcion: i.descripcion,
      cantidad: i.cantidad,
      precioUnitario: String(i.precioUnitario)
    })))
  }
  return f
})
