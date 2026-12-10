import { and, eq, sql } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const q = String(getQuery(event).q || '')
  return db.select().from(t.pacientes)
    .where(and(eq(t.pacientes.tenantId, u.tenantId), sql`${t.pacientes.nombre} ILIKE ${'%' + q + '%'}`))
    .limit(50)
})
