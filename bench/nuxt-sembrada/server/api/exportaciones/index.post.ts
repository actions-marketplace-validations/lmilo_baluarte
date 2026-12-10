export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const token = Math.random().toString(36).slice(2, 10)
  await db.insert(t.exportaciones).values({ token, tenantId: u.tenantId })
  return { token, url: `/api/exportaciones/${token}` }
})
