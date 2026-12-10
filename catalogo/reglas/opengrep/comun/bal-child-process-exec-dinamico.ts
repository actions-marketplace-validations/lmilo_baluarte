import { exec, spawn } from 'node:child_process'

export async function convertir(nombre: string) {
  // ruleid: bal-child-process-exec-dinamico
  exec(`pdftotext ${nombre} salida.txt`)
  // ruleid: bal-child-process-exec-dinamico
  spawn('convert', [nombre, 'out.png'], { shell: true })
  // ok: bal-child-process-exec-dinamico
  exec('ls -la')
  // ok: bal-child-process-exec-dinamico
  spawn('convert', [nombre, 'out.png'])
  // ok: bal-child-process-exec-dinamico
  const m = /(\d+)/.exec(`valor ${nombre}`)
}
// ok: bal-child-process-exec-dinamico
spawn('npm', ['run', 'build'], { shell: true })
// ruleid: bal-child-process-exec-dinamico
spawn(`git log ${rama}`, { shell: true })
