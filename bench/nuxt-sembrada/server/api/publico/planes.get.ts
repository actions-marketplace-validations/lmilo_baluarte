const ORIGENES = ['https://facturin.example', 'https://www.facturin.example']

export default defineEventHandler((event) => {
  const origin = getRequestHeader(event, 'origin') || ''
  if (ORIGENES.includes(origin)) {
    setResponseHeader(event, 'Access-Control-Allow-Origin', origin)
    setResponseHeader(event, 'Vary', 'Origin')
  }
  return [
    { id: 'basico', precio: 49000 },
    { id: 'clinica', precio: 129000 }
  ]
})
