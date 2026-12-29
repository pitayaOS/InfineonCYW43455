# Copyright 2026 Alex Garcia
# SPDX-License-Identifier: Apache-2.0
# paths.sh, for the other scripts, in the repository's folder: `. Tools/paths.sh`. No script guesses where something of yours lies. Set the variables in the environment, or
# once in the file local.env beside README.md, which git does not see: lines like GPIO=~/kexts, without quotes. The environment counts more.
if [ -f local.env ]; then
    while IFS='=' read -r key value || [ -n "$key" ]; do
        case "$key" in ''|\#*) ;; *) [ -n "${!key:-}" ] || export "$key=${value/#\~/$HOME}";; esac
    done < local.env
fi
# need <variable> <what belongs there>
need() { [ -n "${!1:-}" ] || { echo "$1 is not set. It names $2. Set it in the environment or in local.env" >&2; exit 1; }; }
