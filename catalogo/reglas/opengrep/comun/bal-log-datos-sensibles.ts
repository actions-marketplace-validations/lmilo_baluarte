// ruleid: bal-log-datos-sensibles
console.log('login', usuario.email, password)
// ruleid: bal-log-datos-sensibles
logger.info({ msg: 'req' }, event.headers)
// ruleid: bal-log-datos-sensibles
console.debug(await readBody(event))
// ruleid: bal-log-datos-sensibles
consola.warn('auth', headers.authorization)
// ok: bal-log-datos-sensibles
console.error('token inválido para el usuario', usuario.id)
// ok: bal-log-datos-sensibles
console.log('glosa creada', glosa.id)
