#!/usr/bin/env bash
# Code map for coding agents: looks up symbols, callers and file outlines without reading whole files.
set -euo pipefail

# Pinned on purpose. Review the release before raising it: this runs third-party code on your machine.
CODEGRAPH_VERSION="1.6.7"

usage() {
    cat <<EOF
Usage: ./scripts/dev/codemap.sh <command> [args]

  outline <file>      List the symbols in a file with their line numbers
  node <symbol>       Show one symbol's source, callers and callees
  callers <symbol>    List what calls a symbol
  callees <symbol>    List what a symbol calls
  impact <symbol>     List what a change to a symbol can affect
  query <text>        Find symbols by name
  status              Show index statistics

The first run downloads CodeGraph $CODEGRAPH_VERSION from npm and indexes the repository.
Later runs only index changed files. The index stays in .codegraph/ on this machine.
EOF
}

if [[ $# -eq 0 || "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
fi

command="$1"
shift

# Only read-only lookups: other CodeGraph commands change agent settings or start background servers.
case "$command" in
outline)
    if [[ $# -eq 0 ]]; then
        echo "Usage: ./scripts/dev/codemap.sh outline <file>" >&2
        exit 2
    fi
    set -- node --symbols-only --file "$@"
    ;;
node | callers | callees | impact | query | status)
    set -- "$command" "$@"
    ;;
*)
    echo "Unknown command: $command" >&2
    usage >&2
    exit 2
    ;;
esac

export DO_NOT_TRACK=1 CODEGRAPH_TELEMETRY=0 CODEGRAPH_NO_DAEMON=1

cd "$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"

tool_dir="${XDG_CACHE_HOME:-$HOME/.cache}/keepasswm-codemap/$CODEGRAPH_VERSION"
codegraph="$tool_dir/node_modules/.bin/codegraph"

if [[ ! -x "$codegraph" ]]; then
    echo "Installing CodeGraph $CODEGRAPH_VERSION..." >&2
    npm install --prefix "$tool_dir" --ignore-scripts --no-audit --no-fund --loglevel=error \
        "@colbymchenry/codegraph@$CODEGRAPH_VERSION" >&2
fi

if [[ -f .codegraph/codegraph.db ]]; then
    "$codegraph" sync --quiet >&2
else
    echo "Indexing the repository..." >&2
    "$codegraph" init --yes --local-only >&2
fi

exec "$codegraph" "$@"
