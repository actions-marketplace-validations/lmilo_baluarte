import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const tenantId = Number(getQuery(event).tenantId || 1)
  return db.select().from(t.pacientes).where(eq(t.pacientes.tenantId, tenantId))
})
