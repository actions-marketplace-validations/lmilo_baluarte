export default defineEventHandler(async (event) => {
  return { usuario: await requerirUsuario(event) }
})
