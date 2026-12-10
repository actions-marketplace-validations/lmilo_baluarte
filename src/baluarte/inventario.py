"""Inventario del stack: se lee evidencia, nunca se supone. Determinista y sin tokens."""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from pathlib import Path

from pydantic import BaseModel, Field

IGNORAR = {
    'node_modules',
    '.git',
    '.venv',
    'venv',
    'vendor',
    'dist',
    'build',
    '.output',
    '.nuxt',
    '.next',
    '__pycache__',
    '.baluarte',
    '.cache',
    'coverage',
    '.turbo',
    '.expo',
    'android',
    'ios',
    '.wrangler',
    '.vercel',
    '.netlify',
    'storage',
}

LLM_JS = {
    'openai',
    '@anthropic-ai/sdk',
    'ai',
    '@ai-sdk/openai',
    '@ai-sdk/anthropic',
    'langchain',
    '@langchain/core',
    '@modelcontextprotocol/sdk',
    '@google/genai',
    '@google/generative-ai',
    'ollama',
    'groq-sdk',
    '@mistralai/mistralai',
}
LLM_PY = {
    'openai',
    'anthropic',
    'langchain',
    'langchain-core',
    'langgraph',
    'mcp',
    'fastmcp',
    'llama-index',
    'litellm',
    'google-genai',
    'crewai',
    'pydantic-ai',
}


class Inventario(BaseModel):
    raiz: str
    stacks: list[str] = Field(default_factory=list)
    versiones: dict[str, str] = Field(default_factory=dict)
    superficies: dict[str, int] = Field(default_factory=dict)
    archivos: dict[str, list[str]] = Field(default_factory=dict)
    git: dict[str, int | str] = Field(default_factory=dict)

    def tiene(self, *stacks: str) -> bool:
        return any(s in self.stacks for s in stacks)


def _walk(raiz: Path, max_depth: int = 6):
    stack = [(raiz, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_dir():
                if e.name not in IGNORAR and not e.is_symlink() and depth < max_depth:
                    stack.append((e, depth + 1))
            else:
                yield e


def _rel(raiz: Path, p: Path) -> str:
    return str(p.relative_to(raiz))


def _deps_js(pkg: Path) -> dict[str, str]:
    try:
        data = json.loads(pkg.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return {**data.get('devDependencies', {}), **data.get('dependencies', {})}


def _deps_py(raiz: Path, files: list[Path]) -> set[str]:
    names: set[str] = set()
    for f in files:
        try:
            text = f.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        if f.name == 'pyproject.toml':
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            deps = list(data.get('project', {}).get('dependencies', []))
            deps += list(data.get('tool', {}).get('poetry', {}).get('dependencies', {}).keys())
        else:
            deps = text.splitlines()
        for d in deps:
            m = re.match(r'\s*([A-Za-z0-9_.\-]+)', d)
            if m and not d.strip().startswith('#'):
                names.add(m.group(1).lower().replace('_', '-'))
    return names


def construir(raiz: Path) -> Inventario:
    raiz = raiz.resolve()
    inv = Inventario(raiz=str(raiz))
    files = list(_walk(raiz))
    by_name: dict[str, list[Path]] = {}
    for f in files:
        by_name.setdefault(f.name, []).append(f)

    stacks: set[str] = set()
    js: dict[str, str] = {}
    for pkg in by_name.get('package.json', []):
        js.update(_deps_js(pkg))
    py = _deps_py(
        raiz,
        by_name.get('pyproject.toml', [])
        + [f for f in files if re.fullmatch(r'requirements.*\.txt', f.name)],
    )

    def ver(name: str, src: dict[str, str]) -> None:
        if name in src:
            inv.versiones[name] = src[name]

    if 'nuxt' in js:
        stacks.add('nuxt-nitro')
        ver('nuxt', js)
    if 'drizzle-orm' in js:
        stacks.add('drizzle')
        ver('drizzle-orm', js)
    if (
        js.keys() & {'pg', 'postgres', '@neondatabase/serverless', '@vercel/postgres'}
        or 'psycopg' in py
        or 'psycopg2-binary' in py
        or 'asyncpg' in py
    ):
        stacks.add('postgres')
    if (
        '@supabase/supabase-js' in js
        or 'supabase' in py
        or (raiz / 'supabase' / 'config.toml').exists()
    ):
        stacks.add('supabase')
    if 'vite' in js and 'react' in js and 'nuxt' not in js and 'next' not in js:
        stacks.add('vite-react')
    if 'next' in js:
        stacks.add('nextjs')
    if 'expo' in js or 'react-native' in js:
        stacks.add('expo')
        ver('expo', js)
    if 'express' in js or 'hono' in js or 'fastify' in js:
        stacks.add('node-http')
    if 'django' in py:
        stacks.add('django')
    if 'djangorestframework' in py:
        stacks.add('drf')
    if 'fastapi' in py:
        stacks.add('fastapi')
    if js.keys() & LLM_JS or py & LLM_PY:
        stacks.add('llm')
    if js.keys() & {'@modelcontextprotocol/sdk'} or py & {'mcp', 'fastmcp'}:
        stacks.add('mcp')

    for comp in by_name.get('composer.json', []):
        try:
            req = json.loads(comp.read_text(encoding='utf-8')).get('require', {})
        except (OSError, ValueError):
            req = {}
        if 'laravel/framework' in req:
            stacks.add('laravel')
            inv.versiones['laravel/framework'] = req['laravel/framework']
    for php in (
        f
        for f in files
        if f.suffix == '.php'
        and f.parent == raiz
        or (f.suffix == '.php' and f.parent.parent == raiz)
    ):
        try:
            head = php.read_text(encoding='utf-8', errors='ignore')[:2000]
        except OSError:
            continue
        if re.search(r'^\s*\*?\s*Plugin Name:', head, re.M):
            stacks.add('wordpress-plugin')
            break

    def marcar(stack: str, nombres: list[str], key: str) -> None:
        found = [f for n in nombres for f in by_name.get(n, [])]
        if found:
            stacks.add(stack)
            inv.archivos[key] = [_rel(raiz, f) for f in found]

    marcar(
        'docker',
        ['Dockerfile', 'docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml'],
        'docker',
    )
    inv.archivos.setdefault('docker', [])
    inv.archivos['docker'] += [
        _rel(raiz, f)
        for f in files
        if f.name.startswith('Dockerfile.') or f.name.endswith('.Dockerfile')
    ]
    if inv.archivos['docker']:
        stacks.add('docker')
    else:
        inv.archivos.pop('docker')
    marcar('render', ['render.yaml', 'render.yml'], 'render')
    marcar('netlify', ['netlify.toml'], 'netlify')
    marcar('vercel', ['vercel.json'], 'vercel')
    marcar('cloudflare-workers', ['wrangler.toml', 'wrangler.json', 'wrangler.jsonc'], 'wrangler')

    wf = [
        f for f in files if '.github/workflows' in _rel(raiz, f) and f.suffix in ('.yml', '.yaml')
    ]
    if wf:
        stacks.add('github-actions')
        inv.archivos['workflows'] = [_rel(raiz, f) for f in wf]

    # Superficies que deciden qué controles aplican y dónde mira el agente.
    nitro = [
        f
        for f in files
        if re.search(r'(^|/)server/(api|routes|middleware)/', _rel(raiz, f))
        and f.suffix in ('.ts', '.js', '.mjs')
    ]
    if nitro:
        inv.superficies['nitro_handlers'] = len(nitro)
        inv.archivos['nitro_handlers'] = sorted(_rel(raiz, f) for f in nitro)
    schemas = []
    for f in files:
        if f.suffix in ('.ts', '.js') and 'node_modules' not in f.parts:
            try:
                t = f.read_text(encoding='utf-8', errors='ignore')
            except OSError:
                continue
            if 'pgTable(' in t:
                schemas.append(_rel(raiz, f))
                inv.superficies['tablas_drizzle'] = inv.superficies.get(
                    'tablas_drizzle', 0
                ) + t.count('pgTable(')
                inv.superficies['politicas_rls_drizzle'] = (
                    inv.superficies.get('politicas_rls_drizzle', 0)
                    + t.count('pgPolicy(')
                    + t.count('.enableRLS(')
                )
    if schemas:
        inv.archivos['drizzle_schemas'] = sorted(schemas)
    sql = [f for f in files if f.suffix == '.sql']
    if sql:
        inv.archivos['sql'] = sorted(_rel(raiz, f) for f in sql)
        inv.superficies['sql_con_rls'] = sum(
            1
            for f in sql
            if 'ROW LEVEL SECURITY' in f.read_text(encoding='utf-8', errors='ignore').upper()
        )
    envs = [f for f in files if f.name.startswith('.env')]
    if envs:
        # Solo nombres: jamás se lee el contenido de un .env.
        inv.archivos['env'] = sorted(_rel(raiz, f) for f in envs)
    lock = [
        n
        for n in (
            'pnpm-lock.yaml',
            'package-lock.json',
            'yarn.lock',
            'bun.lock',
            'uv.lock',
            'poetry.lock',
            'composer.lock',
            'Pipfile.lock',
        )
        if n in by_name
    ]
    inv.archivos['lockfiles'] = lock

    if (raiz / '.git').exists():
        stacks.add('git')
        try:
            n = subprocess.run(
                ['git', '-C', str(raiz), 'rev-list', '--count', '--all'],
                capture_output=True,
                text=True,
                timeout=30,
            ).stdout.strip()
            inv.git['commits'] = int(n or 0)
            tracked = subprocess.run(
                ['git', '-C', str(raiz), 'ls-files', '--', '*.env', '.env*', '**/.env*'],
                capture_output=True,
                text=True,
                timeout=30,
            ).stdout
            inv.git['env_versionados'] = len(
                [
                    x
                    for x in tracked.splitlines()
                    if not x.endswith(('.example', '.sample', '.template'))
                ]
            )
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

    inv.stacks = sorted(stacks)
    return inv
