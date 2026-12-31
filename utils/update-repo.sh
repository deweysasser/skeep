#!/usr/bin/env bash
#
# Rename this project from the template defaults to a new repository.
#
# Usage:
#   ./utils/update-repo.sh                          # auto-detect from git origin
#   ./utils/update-repo.sh github.com/user/myapp    # explicit repository path
#
# Renames the package and binary (myapp), the library crate (myapp), and the
# repository URL. READMEs are left alone: they refer to the template repository.
#
set -euo pipefail

OLD_REPO="github.com/deweysasser/rust-program"
OLD_NAME="rust-program"
OLD_CRATE="rust_program"

get_repo_from_origin() {
    local url
    url=$(git remote get-url origin 2>/dev/null) || {
        echo "Error: no argument provided and no git origin remote found." >&2
        exit 1
    }

    # Normalize the URL to host/owner/repo:
    #   git@github.com:user/repo.git       -> github.com/user/repo
    #   https://github.com/user/repo.git   -> github.com/user/repo
    #   ssh://git@github.com/user/repo.git -> github.com/user/repo
    url="${url%.git}"
    url="${url#https://}"
    url="${url#http://}"
    url="${url#ssh://}"
    url="${url#*@}"     # drop any user[:token]@ so credentials never reach the files
    url="${url/://}"

    echo "$url"
}

if [ $# -ge 1 ]; then
    NEW_REPO="$1"
else
    NEW_REPO=$(get_repo_from_origin)
fi

if [[ ! "$NEW_REPO" =~ ^[A-Za-z0-9.-]+(/[A-Za-z0-9._-]+)+$ ]]; then
    echo "Error: '$NEW_REPO' is not a repository path like github.com/user/repo." >&2
    exit 1
fi

NEW_NAME=$(basename "$NEW_REPO")
NEW_CRATE="${NEW_NAME//-/_}"

if [[ ! "$NEW_NAME" =~ ^[a-z][a-z0-9_-]*$ ]]; then
    echo "Error: '$NEW_NAME' is not a valid Cargo package name (lowercase letters, digits, - and _)." >&2
    exit 1
fi

if [ "$NEW_REPO" = "$OLD_REPO" ]; then
    echo "Repository is already $OLD_REPO; nothing to do."
    exit 0
fi

echo "Renaming project: $OLD_REPO -> $NEW_REPO (package $NEW_NAME, crate $NEW_CRATE)"

FILES=(Cargo.toml Cargo.lock Dockerfile .chglog/config.yml)
while IFS= read -r -d '' f; do
    FILES+=("${f#./}")
done < <(find ./src ./tests -name '*.rs' -print0)

for f in "${FILES[@]}"; do
    [ -f "$f" ] || continue
    if grep -qE "${OLD_REPO}|${OLD_NAME}|${OLD_CRATE}" "$f"; then
        # Repository first, so its trailing name is not renamed twice.
        sed -i.bak \
            -e "s|${OLD_REPO}|${NEW_REPO}|g" \
            -e "s|${OLD_CRATE}|${NEW_CRATE}|g" \
            -e "s|${OLD_NAME}|${NEW_NAME}|g" \
            "$f"
        rm -f "$f.bak"
        echo "  updated $f"
    fi
done

echo "Done. Run 'cargo test' to check the result."
