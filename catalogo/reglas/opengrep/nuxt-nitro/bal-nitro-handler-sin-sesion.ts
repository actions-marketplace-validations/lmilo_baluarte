// ruleid: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  const rows = await db.select().from(facturas)
  return rows
})

// ruleid: bal-nitro-handler-sin-sesion
export default eventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  return db.query.pacientes.findFirst({ where: eq(pacientes.id, Number(id)) })
})

// ok: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  const { user } = await requireUserSession(event)
  return db.select().from(facturas).where(eq(facturas.ownerId, user.id))
})

// ok: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  const usuario = event.context.user
  if (!usuario) throw createError({ statusCode: 401 })
  return usuario
})

// ok: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  const sesion = await requireSesion(event)
  return listarGlosas(sesion.tenantId)
})

// ok: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  return db.select().from(usuarios)
})

// ok: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  const actor = await exigirSesion(event)
  return listarPaseos(actor.tenantId)
})

// ok: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  const gestora = await requireGestora(event)
  return fincasDe(gestora.id)
})

// ruleid: bal-nitro-handler-sin-sesion
export default defineEventHandler(async (event) => {
  const cuerpo = await readValidatedBody(event, esquema.parse)
  return db.insert(fincas).values(cuerpo)
})
