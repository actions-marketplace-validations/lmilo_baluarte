import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  if (u.rol !== 'admin') throw createError({ statusCode: 403, statusMessage: 'Solo admin' })
  const rows = await db.select().from(t.usuarios).where(eq(t.usuarios.tenantId, u.tenantId))
  const cols = ['id', 'email', 'nombre', 'rol', 'passwordHash', 'creadoEn'] as const
  const csv = [cols.join(','), ...rows.map(r => cols.map(c => JSON.stringify(String(r[c]))).join(','))].join('\n')
  setResponseHeader(event, 'content-type', 'text/csv')
  return csv
})
