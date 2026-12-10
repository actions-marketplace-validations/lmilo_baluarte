import { and, eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const id = Number(getRouterParam(event, 'id'))
  const [p] = await db.select().from(t.pacientes)
    .where(and(eq(t.pacientes.id, id), eq(t.pacientes.tenantId, u.tenantId))).limit(1)
  if (!p) throw createError({ statusCode: 404, statusMessage: 'No existe' })
  return p
})
