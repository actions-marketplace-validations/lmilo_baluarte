export default defineEventHandler(async (event) => {
  try {
    return await procesar(event)
  } catch (err: any) {
    // ruleid: bal-nitro-error-stack
    throw createError({ statusCode: 500, data: { detalle: err.stack } })
  }
})

export default defineEventHandler(async (event) => {
  try {
    return await procesar(event)
  } catch (e) {
    // ruleid: bal-nitro-error-stack
    return { ok: false, stack: e.stack }
  }
})

export default defineEventHandler(async (event) => {
  try {
    return await procesar(event)
  } catch (e) {
    console.error(e.stack)
    // ok: bal-nitro-error-stack
    throw createError({ statusCode: 500, statusMessage: 'Error interno' })
  }
})
