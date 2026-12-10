#!/usr/bin/env bash
# Guardián de baluarte (PreToolUse). Falla CERRADO durante una corrida: si el
# verificador en Python no puede correr, se bloquea en vez de dejar pasar todo.
evento=$(cat)
cwd=$(printf '%s' "$evento" | sed -n 's/.*"cwd"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
d=${cwd:-$PWD}
activa=0
while [ -n "$d" ] && [ "$d" != "/" ]; do
  [ -f "$d/.baluarte/corrida-activa" ] && activa=1 && break
  d=$(dirname "$d")
done
[ "$activa" = 0 ] && exit 0
export UV_PROJECT_ENVIRONMENT="${CLAUDE_PLUGIN_DATA:-$HOME/.cache/baluarte}/venv"
printf '%s' "$evento" | uv run --quiet --project "${CLAUDE_PLUGIN_ROOT}" python -m baluarte.guardian
rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 2 ]; then
  echo "[baluarte guardián] BLOQUEADO: el guardián no pudo evaluar el comando (exit $rc); se falla cerrado" >&2
  exit 2
fi
exit $rc
