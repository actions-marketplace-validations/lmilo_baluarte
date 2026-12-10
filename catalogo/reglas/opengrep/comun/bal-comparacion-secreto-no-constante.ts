// ruleid: bal-comparacion-secreto-no-constante
if (getHeader(event, 'x-api-key') === process.env.INTERNAL_API_KEY) permitir()
// ruleid: bal-comparacion-secreto-no-constante
if (signature !== expectedSignature) throw createError({ statusCode: 401 })
// ok: bal-comparacion-secreto-no-constante
if (token === undefined) return
// ok: bal-comparacion-secreto-no-constante
if (tokenType === 'Bearer') seguir()
// ok: bal-comparacion-secreto-no-constante
if (process.env.NODE_ENV === 'production') x()
// ok: bal-comparacion-secreto-no-constante
if (!timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSignature))) throw new Error()
