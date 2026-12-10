import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  return db.select({
    id: t.usuarios.id, email: t.usuarios.email, nombre: t.usuarios.nombre, rol: t.usuarios.rol
  }).from(t.usuarios).where(eq(t.usuarios.tenantId, u.tenantId))
})
