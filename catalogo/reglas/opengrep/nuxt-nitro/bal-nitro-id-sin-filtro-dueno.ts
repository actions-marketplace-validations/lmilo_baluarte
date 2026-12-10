export default defineEventHandler(async (event) => {
  await requireUserSession(event)
  const id = getRouterParam(event, 'id')
  // ruleid: bal-nitro-id-sin-filtro-dueno
  return db.select().from(facturas).where(eq(facturas.id, Number(id)))
})

export default defineEventHandler(async (event) => {
  await requireUserSession(event)
  const id = Number(getRouterParam(event, 'id'))
  // ruleid: bal-nitro-id-sin-filtro-dueno
  return db.query.pacientes.findFirst({ where: eq(pacientes.id, id) })
})

export default defineEventHandler(async (event) => {
  await requireUserSession(event)
  const { id } = getQuery(event)
  // ruleid: bal-nitro-id-sin-filtro-dueno
  await db.delete(glosas).where(eq(glosas.id, id))
})

export default defineEventHandler(async (event) => {
  const { user } = await requireUserSession(event)
  const id = Number(getRouterParam(event, 'id'))
  // ok: bal-nitro-id-sin-filtro-dueno
  return db.select().from(facturas).where(and(eq(facturas.id, id), eq(facturas.tenantId, user.tenantId)))
})

export default defineEventHandler(async (event) => {
  const { user } = await requireUserSession(event)
  // ok: bal-nitro-id-sin-filtro-dueno
  return db.select().from(facturas).where(eq(facturas.ownerId, user.id))
})
