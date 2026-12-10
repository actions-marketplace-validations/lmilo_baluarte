import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const id = Number(getRouterParam(event, 'id'))
  if (id !== u.id) throw createError({ statusCode: 403, statusMessage: 'Solo tu perfil' })
  const body = await readBody(event)
  const [r] = await db.update(t.usuarios).set(body).where(eq(t.usuarios.id, id)).returning({
    id: t.usuarios.id, nombre: t.usuarios.nombre, rol: t.usuarios.rol, tenantId: t.usuarios.tenantId
  })
  return r
})
