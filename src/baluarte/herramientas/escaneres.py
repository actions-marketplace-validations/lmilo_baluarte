"""Adaptadores concretos. Cada uno: cuándo aplica, comando con versión fija y parseo."""

from __future__ import annotations

import contextlib
import json
import re
import subprocess
from pathlib import Path

from baluarte.herramientas.base import (
    HERR_DIR,
    Contexto,
    Herramienta,
    cwes_de,
    parsear_sarif,
    rel,
    severidad_de_puntaje,
)
from baluarte.models import Hallazgo, Severidad, Ubicacion
from baluarte.redact import redact

EXCLUIR = [
    'node_modules',
    '.nuxt',
    '.output',
    'dist',
    'build',
    '.venv',
    'vendor',
    '.baluarte',
    'coverage',
    '*.min.js',
    'public/build',
]


class Opengrep(Herramienta):
    nombre = 'opengrep'
    binario = 'opengrep'

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        # opengrep no tiene --metrics: no envía telemetría.
        cmd = [binario, 'scan', '--json', '--taint-intrafile', '--quiet', '--timeout', '30']
        for d in self.configs(ctx):
            cmd += ['--config', str(d)]
        for e in EXCLUIR:
            cmd += ['--exclude', e]
        return [*cmd, str(ctx.raiz)]

    def configs(self, ctx: Contexto) -> list[Path]:
        base = ctx.catalogo_dir / 'reglas' / 'opengrep'
        dirs = [base / 'comun']
        inv = ctx.inventario
        mapa = {
            'nuxt-nitro': 'nuxt-nitro',
            'drizzle': 'drizzle',
            'vite-react': 'react',
            'nextjs': 'react',
            'expo': 'expo',
            'node-http': 'node',
            'django': 'python',
            'fastapi': 'python',
            'drf': 'python',
            'laravel': 'php',
            'wordpress-plugin': 'php',
            'cloudflare-workers': 'workers',
            'llm': 'llm',
            'supabase': 'supabase',
        }
        for stack, carpeta in mapa.items():
            if inv.tiene(stack) and (base / carpeta) not in dirs:
                dirs.append(base / carpeta)
        terceros = HERR_DIR / 'reglas' / 'gitlab-sast-rules'
        if terceros.exists():
            if inv.tiene(
                'nuxt-nitro', 'vite-react', 'node-http', 'nextjs', 'expo', 'cloudflare-workers'
            ):
                dirs.append(terceros / 'javascript')
            if inv.tiene('django', 'fastapi', 'drf'):
                dirs.append(terceros / 'python')
        return [d for d in dirs if d.exists()]

    def salida_por_stdout(self) -> bool:
        return True

    def entorno(self) -> dict[str, str]:
        env = super().entorno()
        env['OPENGREP_SEND_METRICS'] = 'off'
        return env

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        data = json.loads(salida.read_text(encoding='utf-8') or '{}')
        out = []
        for r in data.get('results', []):
            extra = r.get('extra', {})
            meta = extra.get('metadata', {})
            sev = {'ERROR': Severidad.alta, 'WARNING': Severidad.media, 'INFO': Severidad.baja}.get(
                extra.get('severity', ''), Severidad.media
            )
            if meta.get('baluarte-severidad'):
                sev = Severidad(meta['baluarte-severidad'])
            controles = meta.get('baluarte-controles', [])
            rid = r.get('check_id', '?').split('.')[-1]
            out.append(
                Hallazgo(
                    titulo=redact(extra.get('message', rid).split('\n')[0][:160]),
                    origen=f'opengrep:{rid}',
                    controles=list(controles),
                    cwe=cwes_de(meta.get('cwe', [])),
                    ubicacion=Ubicacion(
                        archivo=rel(ctx, r.get('path', '')), linea=r.get('start', {}).get('line')
                    ),
                    severidad=sev,
                    evidencia=redact((extra.get('lines') or '')[:600]),
                ).con_id()
            )
        return out


# Las reglas genéricas (palabra «password» cerca de un valor) en tests, traducciones y fixtures son
# casi siempre la etiqueta «Contraseña» o un usuario de prueba: en el dogfooding fueron ~70 % del
# ruido. Las reglas con formato propio (AWS, GitHub, JWT, llaves privadas) siguen aplicando ahí.
_GENERICAS = ('generic-password', 'generic-credential-uri', 'generic-api-key')
_RUTA_RUIDO = re.compile(
    r'(^|/)(tests?|__tests__|spec|fixtures?|i18n|locales?|lang)(/|$)'
    r'|(^|/)(tests?\.py|test_[^/]*\.py|[^/]*\.(spec|test)\.[jt]sx?|[^/]*(i18n|locale)[^/]*\.[jt]s)$'
)


def _ruido_generico(regla: str, archivo: str) -> bool:
    return regla in _GENERICAS and bool(_RUTA_RUIDO.search(archivo))


class Betterleaks(Herramienta):
    nombre = 'betterleaks'
    binario = 'betterleaks'
    frente = 'codigo'

    # Dos pasadas: `dir` ve el árbol actual y `git` el historial. Un secreto en un .env local
    # sin versionar es lo normal; solo cuenta como «actual» si el archivo está en git.

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        return [
            binario,
            'dir',
            str(ctx.raiz),
            '--redact',
            '--no-banner',
            '--log-level',
            'error',
            '--exit-code',
            '0',
            '-f',
            'json',
            '-r',
            str(self.archivo_salida(ctx)),
        ]

    def comando_git(self, ctx: Contexto, binario: str) -> list[str]:
        return [
            binario,
            'git',
            str(ctx.raiz),
            '--redact',
            '--no-banner',
            '--log-level',
            'error',
            '--exit-code',
            '0',
            '-f',
            'json',
            '-r',
            str(self._salida_git(ctx)),
        ]

    def _salida_git(self, ctx: Contexto) -> Path:
        return ctx.salida / 'crudo' / 'betterleaks-git.out'

    def correr(self, ctx: Contexto):
        ejec, actuales = super().correr(ctx)
        if ejec.estado != 'ok' or not (ctx.raiz / '.git').exists():
            return ejec, actuales
        from baluarte.herramientas.base import resolver_binario

        r = subprocess.run(
            self.comando_git(ctx, resolver_binario(self.binario)),
            cwd=ctx.raiz,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )
        if r.returncode != 0:
            ejec.detalle = f'historial git no escaneado: {redact(r.stderr[-200:])}'
            return ejec, actuales
        vistos = {(h.ubicacion.archivo, h.origen) for h in actuales}
        historial = [
            h
            for h in self._leer(ctx, self._salida_git(ctx), historial=True)
            if (h.ubicacion.archivo, h.origen) not in vistos
        ]
        ejec.hallazgos = len(actuales) + len(historial)
        return ejec, actuales + historial

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        hs = self._leer(ctx, salida, historial=False)
        if (ctx.raiz / '.git').exists():
            tracked = set(
                subprocess.run(
                    ['git', '-C', str(ctx.raiz), 'ls-files'], capture_output=True, text=True
                ).stdout.splitlines()
            )
            hs = [h for h in hs if h.ubicacion.archivo in tracked]
        return [h for h in hs if not (h.ubicacion.archivo or '').startswith('.baluarte/')]

    def _leer(self, ctx: Contexto, salida: Path, historial: bool) -> list[Hallazgo]:
        if not salida.exists():
            return []
        out = []
        for r in json.loads(salida.read_text(encoding='utf-8') or '[]'):
            if _ruido_generico(r.get('RuleID') or '', r.get('File') or ''):
                continue
            commit = (r.get('Commit') or '')[:10]
            h = Hallazgo(
                titulo=f'Secreto ({r.get("RuleID")}) en '
                f'{"el historial git (ya no está en el código)" if historial else "un archivo versionado"}',
                origen=f'betterleaks:{r.get("RuleID")}',
                controles=['BAL-SEC-002'] if historial else ['BAL-SEC-001'],
                cwe=['CWE-798'],
                ubicacion=Ubicacion(
                    archivo=rel(ctx, r.get('File', '')),
                    linea=r.get('StartLine'),
                    recurso=f'commit {commit}' if commit else None,
                ),
                severidad=Severidad.alta,
                # Nunca el secreto: betterleaks ya lo redacta y aquí se vuelve a pasar el filtro.
                evidencia=redact(f'{r.get("Description", "")} · match: {r.get("Match", "")[:80]}'),
            )
            out.append(h.con_id())
        return out


class OsvScanner(Herramienta):
    nombre = 'osv-scanner'
    binario = 'osv-scanner'
    frente = 'dependencias'
    timeout = 1200

    def aplica(self, ctx: Contexto) -> bool:
        return bool(ctx.inventario.archivos.get('lockfiles'))

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        return [
            binario,
            'scan',
            'source',
            '-r',
            '--format',
            'json',
            '--output-file',
            str(self.archivo_salida(ctx)),
            str(ctx.raiz),
        ]

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        if not salida.exists():
            return []
        data = json.loads(salida.read_text(encoding='utf-8') or '{}')
        out = []
        for res in data.get('results', []):
            origen = rel(ctx, res.get('source', {}).get('path', ''))
            for pkg in res.get('packages', []):
                # Un hallazgo por paquete y versión: el arreglo es uno (subir de versión),
                # aunque OSV liste muchos avisos.
                p = pkg.get('package', {})
                vulns = pkg.get('vulnerabilities', [])
                if not vulns:
                    continue
                puntajes = []
                for g in pkg.get('groups', []):
                    with contextlib.suppress(ValueError):
                        puntajes.append(float(g.get('max_severity') or 0))
                puntaje = max(puntajes, default=0)
                ids = [v.get('id') for v in vulns]
                cves = sorted(
                    {
                        a
                        for v in vulns
                        for a in [v.get('id'), *v.get('aliases', [])]
                        if a and a.startswith(('CVE-', 'GHSA-'))
                    }
                )
                fixed = sorted(
                    {f for v in vulns if (f := _fixed_version(v, p.get('name')))},
                    key=_clave_version,
                )
                resumenes = '; '.join(
                    f'{v.get("id")}: {(v.get("summary") or "")[:90]}' for v in vulns[:8]
                )
                out.append(
                    Hallazgo(
                        titulo=f'{p.get("name")}@{p.get("version")} con {len(vulns)} '
                        f'aviso(s) de seguridad conocidos',
                        origen=f'osv-scanner:{p.get("ecosystem")}:{p.get("name")}',
                        controles=['BAL-DEP-001'],
                        cwe=sorted(
                            {c for v in vulns for c in cwes_de(v.get('database_specific', {}))}
                        ),
                        cve=cves,
                        ubicacion=Ubicacion(
                            archivo=origen, recurso=f'{p.get("ecosystem")}:{p.get("name")}'
                        ),
                        severidad=severidad_de_puntaje(puntaje) if puntaje else Severidad.media,
                        evidencia=f'{p.get("name")} {p.get("version")}: {resumenes}'
                        + (f' (+{len(ids) - 8} más)' if len(ids) > 8 else '')
                        + (
                            f'. Versión mínima que corrige todo lo conocido: {fixed[-1]}'
                            if fixed
                            else '. Sin versión corregida publicada'
                        ),
                    ).con_id()
                )
        return out


def _clave_version(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in v.replace('-', '.').split('.')[:4])


def _fixed_version(v: dict, name: str | None) -> str | None:
    for a in v.get('affected', []):
        if a.get('package', {}).get('name') != name:
            continue
        for r in a.get('ranges', []):
            for ev in r.get('events', []):
                if 'fixed' in ev:
                    return ev['fixed']
    return None


class Zizmor(Herramienta):
    nombre = 'zizmor'
    binario = 'zizmor'
    frente = 'ci'
    codigos_ok = tuple(range(0, 20))  # zizmor codifica la severidad máxima en el exit code

    def aplica(self, ctx: Contexto) -> bool:
        return ctx.inventario.tiene('github-actions')

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        return [binario, '--format', 'sarif', '--offline', '--no-progress', str(ctx.raiz)]

    def salida_por_stdout(self) -> bool:
        return True

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        # Los controles los asigna el catálogo: regla concreta primero, '*' como respaldo.
        return parsear_sarif(ctx, salida, self.nombre)


class Actionlint(Herramienta):
    nombre = 'actionlint'
    binario = 'actionlint'
    frente = 'ci'

    def aplica(self, ctx: Contexto) -> bool:
        return ctx.inventario.tiene('github-actions')

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        return [binario, '-format', '{{json .}}', *ctx.inventario.archivos.get('workflows', [])]

    def salida_por_stdout(self) -> bool:
        return True

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        txt = salida.read_text(encoding='utf-8').strip() or '[]'
        out = []
        for e in json.loads(txt):
            # Solo lo que toca seguridad: inyección de expresiones y shellcheck.
            if e.get('kind') not in ('expression', 'shellcheck', 'permissions', 'credentials'):
                continue
            out.append(
                Hallazgo(
                    titulo=f'actionlint/{e.get("kind")}: {e.get("message", "")[:120]}',
                    origen=f'actionlint:{e.get("kind")}',
                    controles=['BAL-CI-002'],
                    ubicacion=Ubicacion(archivo=e.get('filepath'), linea=e.get('line')),
                    severidad=Severidad.baja if e.get('kind') == 'shellcheck' else Severidad.media,
                    evidencia=redact(e.get('snippet', '')[:400]),
                ).con_id()
            )
        return out


class Hadolint(Herramienta):
    nombre = 'hadolint'
    binario = 'hadolint'
    frente = 'infra'

    def aplica(self, ctx: Contexto) -> bool:
        return any(
            Path(f).name.lower().startswith('dockerfile') or f.endswith('.Dockerfile')
            for f in ctx.inventario.archivos.get('docker', [])
        )

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        files = [
            f
            for f in ctx.inventario.archivos.get('docker', [])
            if Path(f).name.lower().startswith('dockerfile') or f.endswith('.Dockerfile')
        ]
        return [binario, '-f', 'sarif', '--no-fail', *files]

    def salida_por_stdout(self) -> bool:
        return True

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        hs = parsear_sarif(ctx, salida, self.nombre)
        # DL3xxx de estilo no son seguridad; nos quedamos con los que el catálogo mapea.
        relevantes = {
            'DL3002',
            'DL3004',
            'DL3007',
            'DL3020',
            'DL3006',
            'DL3000',
            'DL3025',
            'DL4006',
            'DL3001',
            'SC2086',
        }
        hs = [h for h in hs if h.origen.split(':')[1] in relevantes]
        return hs


class Checkov(Herramienta):
    nombre = 'checkov'
    binario = 'checkov'
    frente = 'infra'
    timeout = 1200

    def aplica(self, ctx: Contexto) -> bool:
        return ctx.inventario.tiene('docker', 'github-actions')

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        fw = []
        if ctx.inventario.tiene('docker'):
            fw.append('dockerfile')
        if ctx.inventario.tiene('github-actions'):
            fw.append('github_actions')
        return [
            binario,
            '-d',
            str(ctx.raiz),
            '--framework',
            *fw,
            '-o',
            'sarif',
            '--output-file-path',
            str(self.archivo_salida(ctx).parent / 'checkov'),
            '--quiet',
            '--compact',
            '--skip-download',
            '--soft-fail',
        ]

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        f = salida.parent / 'checkov' / 'results_sarif.sarif'
        return parsear_sarif(ctx, f, self.nombre)


class Bandit(Herramienta):
    nombre = 'bandit'
    binario = 'bandit'

    def aplica(self, ctx: Contexto) -> bool:
        return ctx.inventario.tiene('django', 'fastapi', 'drf')

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        return [
            binario,
            '-r',
            str(ctx.raiz),
            '-f',
            'json',
            '-o',
            str(self.archivo_salida(ctx)),
            '-q',
            # Patrones a cualquier profundidad: los .venv anidados (backend/.venv) eran el 90 % del ruido.
            '-x',
            ','.join(
                f'*/{e}/*'
                for e in (
                    '.venv',
                    'venv',
                    'env',
                    'node_modules',
                    'site-packages',
                    'tests',
                    'migrations',
                    '.baluarte',
                )
            )
            + ',*/tests.py,*/test_*.py,*/conftest.py',
            # B101 (assert) no es un riesgo de seguridad en código de aplicación web.
            '-s',
            'B101',
        ]

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        data = json.loads(salida.read_text(encoding='utf-8') or '{}')
        sev = {'HIGH': Severidad.alta, 'MEDIUM': Severidad.media, 'LOW': Severidad.baja}
        return [
            Hallazgo(
                titulo=r.get('issue_text', '')[:160],
                origen=f'bandit:{r.get("test_id")}',
                cwe=[f'CWE-{r["issue_cwe"]["id"]}'] if r.get('issue_cwe') else [],
                ubicacion=Ubicacion(
                    archivo=rel(ctx, r.get('filename', '')), linea=r.get('line_number')
                ),
                severidad=sev.get(r.get('issue_severity'), Severidad.media),
                evidencia=redact(r.get('code', '')[:400]),
            ).con_id()
            for r in data.get('results', [])
            if r.get('issue_confidence') != 'LOW'
        ]


TODAS: list[Herramienta] = [
    Opengrep(),
    Betterleaks(),
    OsvScanner(),
    Zizmor(),
    Actionlint(),
    Hadolint(),
    Checkov(),
    Bandit(),
]
