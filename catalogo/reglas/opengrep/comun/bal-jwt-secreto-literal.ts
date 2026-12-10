// ruleid: bal-jwt-secreto-literal
const t = jwt.sign({ sub: u.id }, 'mi-secreto-super-seguro', { expiresIn: '1h' })
// ruleid: bal-jwt-secreto-literal
const p = jwt.verify(token, process.env.JWT_SECRET || 'dev-secret')
// ruleid: bal-jwt-secreto-literal
const llave = new TextEncoder().encode('clave-de-firma')
// ruleid: bal-jwt-secreto-literal
const s = await useSession(event, { password: 'una-clave-de-al-menos-32-caracteres!!' })
// ok: bal-jwt-secreto-literal
const t2 = jwt.sign({ sub: u.id }, process.env.JWT_SECRET!, { expiresIn: '1h' })
// ok: bal-jwt-secreto-literal
const s2 = await useSession(event, { password: useRuntimeConfig().session.password })
// ok: bal-jwt-secreto-literal
const llave2 = new TextEncoder().encode(config.jwtSecret)
