export default defineEventHandler((event) => {
  // ruleid: bal-nitro-cors-origen-reflejado
  setResponseHeader(event, 'Access-Control-Allow-Origin', getHeader(event, 'origin') || '*')
  setResponseHeader(event, 'Access-Control-Allow-Credentials', 'true')
})

export default defineEventHandler((event) => {
  // ruleid: bal-nitro-cors-origen-reflejado
  handleCors(event, { origin: '*', credentials: true, methods: '*' })
})

export default defineEventHandler((event) => {
  const origin = getRequestHeader(event, 'origin')
  if (PERMITIDOS.includes(origin)) {
    // ok: bal-nitro-cors-origen-reflejado
    setResponseHeader(event, 'Access-Control-Allow-Origin', origin)
  }
})

export default defineEventHandler((event) => {
  // ok: bal-nitro-cors-origen-reflejado
  handleCors(event, { origin: ['https://app.ejemplo.com'], credentials: true })
})

export default defineEventHandler((event) => {
  const o = getHeader(event, 'origin')
  // ruleid: bal-nitro-cors-origen-reflejado
  setResponseHeader(event, 'Access-Control-Allow-Origin', o)
  setResponseHeader(event, 'Access-Control-Allow-Origin', '*')
  // ruleid: bal-nitro-cors-origen-reflejado
  setResponseHeader(event, 'Access-Control-Allow-Credentials', 'true')
})
