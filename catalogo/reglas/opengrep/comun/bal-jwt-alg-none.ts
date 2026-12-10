// ruleid: bal-jwt-alg-none
const t1 = jwt.sign(payload, '', { algorithm: 'none' })
// ruleid: bal-jwt-alg-none
const p1 = jwt.verify(token, secreto, { algorithms: ['HS256', 'none'] })
// ruleid: bal-jwt-alg-none
const p2 = jwt.verify(token, null)
const datos = jwt.decode(token)
// ruleid: bal-jwt-alg-none
if (datos.role === 'admin') permitir()
// ok: bal-jwt-alg-none
const p3 = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] })
// ok: bal-jwt-alg-none
const { payload } = await jwtVerify(token, llave, { algorithms: ['EdDSA'] })
