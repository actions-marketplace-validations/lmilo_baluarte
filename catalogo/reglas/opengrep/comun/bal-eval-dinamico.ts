// ruleid: bal-eval-dinamico
const r = eval(formula)
// ruleid: bal-eval-dinamico
const f = new Function('a', 'b', cuerpo)
// ruleid: bal-eval-dinamico
vm.runInNewContext(codigo, contexto)
// ok: bal-eval-dinamico
const r2 = eval('1 + 1')
// ok: bal-eval-dinamico
const f2 = new Function('a', 'return a * 2')
// ok: bal-eval-dinamico
setTimeout(() => refrescar(), 1000)
