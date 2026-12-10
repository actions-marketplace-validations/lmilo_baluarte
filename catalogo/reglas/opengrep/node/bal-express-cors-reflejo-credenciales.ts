// ruleid: bal-express-cors-reflejo-credenciales
app.use(cors({ origin: true, credentials: true }))
// ruleid: bal-express-cors-reflejo-credenciales
app.use('*', cors({ origin: (origin) => origin, credentials: true }))
// ok: bal-express-cors-reflejo-credenciales
app.use(cors({ origin: ['https://app.ejemplo.com'], credentials: true }))
// ok: bal-express-cors-reflejo-credenciales
app.use(cors({ origin: '*' }))
