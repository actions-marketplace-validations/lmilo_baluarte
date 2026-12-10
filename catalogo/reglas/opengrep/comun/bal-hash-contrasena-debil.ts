// ruleid: bal-hash-contrasena-debil
const h = crypto.createHash('sha256').update(body.password).digest('hex')
// ruleid: bal-hash-contrasena-debil
const h2 = md5(nuevaContrasena)
// ok: bal-hash-contrasena-debil
const etag = createHash('sha256').update(contenido).digest('hex')
// ok: bal-hash-contrasena-debil
const h3 = await hashPassword(body.password)
