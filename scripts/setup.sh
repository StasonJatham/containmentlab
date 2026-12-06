#!/bin/sh
# Install local prerequisites and build ContainmentLab from its source checkout.
set -eu

case "${1:-}" in
    -h|--help)
        printf '%s\n' 'Usage: sh setup.sh' 'Set CONTAINMENTLAB_DIR to override the checkout directory.'
        exit 0
        ;;
    '') ;;
    *) printf '%s\n' 'Unexpected argument. See --help.' >&2; exit 2 ;;
esac

checkout=${CONTAINMENTLAB_DIR:-"$HOME/Code/containmentlab"}
repository=https://github.com/StasonJatham/containmentlab.git
scratch=$(mktemp -d)
trap 'rm -r "$scratch"' EXIT

needs_sqlite() {
    ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --atleast-version=3.45.3 sqlite3
}

case "$(uname -s)" in
    Darwin)
        if ! xcode-select -p >/dev/null 2>&1; then
            xcode-select --install
            printf '%s\n' 'Complete the Command Line Tools installation and rerun setup.'
            exit 0
        fi
        if ! command -v brew >/dev/null 2>&1; then
            for brew_path in /opt/homebrew/bin/brew /usr/local/bin/brew; do
                if [ -x "$brew_path" ]; then
                    eval "$("$brew_path" shellenv)"
                    break
                fi
            done
        fi
        if ! command -v brew >/dev/null 2>&1; then
            curl --fail --silent --show-error --location --proto '=https' \
                https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh -o "$scratch/homebrew.sh"
            /bin/bash "$scratch/homebrew.sh" </dev/tty
            for brew_path in /opt/homebrew/bin/brew /usr/local/bin/brew; do
                if [ -x "$brew_path" ]; then
                    eval "$("$brew_path" shellenv)"
                    break
                fi
            done
        fi
        brew install sqlite pkgconf
        PKG_CONFIG_PATH="$(brew --prefix sqlite)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
        export PKG_CONFIG_PATH
        ;;
    Linux)
        if ! command -v apt-get >/dev/null 2>&1; then
            printf '%s\n' 'Use Debian 13 or Ubuntu 26.04, or follow the manual build instructions for your distribution.' >&2
            exit 1
        fi
        if needs_sqlite || ! command -v cc >/dev/null 2>&1 || ! command -v ssh >/dev/null 2>&1 ||
            ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
            if [ "$(id -u)" -eq 0 ]; then
                apt-get update
                apt-get install -y build-essential pkg-config libsqlite3-dev openssh-client git curl ca-certificates
            else
                sudo apt-get update </dev/tty
                sudo apt-get install -y build-essential pkg-config libsqlite3-dev openssh-client git curl ca-certificates </dev/tty
            fi
        fi
        ;;
    *) printf '%s\n' 'Run setup on macOS, Linux, or Windows through WSL 2.' >&2; exit 1 ;;
esac

if needs_sqlite; then
    printf '%s\n' 'SQLite development files version 3.45.3 or newer are required.' >&2
    exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
    if [ ! -x "$HOME/.cargo/bin/cargo" ]; then
        curl --fail --silent --show-error --location --proto '=https' https://sh.rustup.rs -o "$scratch/rustup-init.sh"
        sh "$scratch/rustup-init.sh" -y --profile minimal --no-modify-path
    fi
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
fi

if [ ! -e "$checkout" ]; then
    mkdir -p "$(dirname "$checkout")"
    git clone -- "$repository" "$checkout"
fi
cd "$checkout"
if [ ! -x ./containmentlab ] || [ ! -f .env.example ] || [ ! -f Cargo.lock ]; then
    printf '%s\n' 'The destination is not a ContainmentLab checkout.' >&2
    exit 1
fi

./containmentlab --version
if [ ! -e .env ]; then
    (umask 077; cp .env.example .env)
fi
printf 'Checkout: %s\nEdit .env with your T-Pot connection settings, then run ./containmentlab.\n' "$checkout"
