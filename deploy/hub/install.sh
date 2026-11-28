#!/bin/sh
# Pillar HUB installer -- the central server, NOT a cPanel agent.
#
#   sh deploy/hub/install.sh [--dry-run] [--prefix DIR] [--help]
#
# Installs the hub on its own server (AlmaLinux/RHEL/Rocky/Fedora/Debian/Ubuntu):
# a venv with the hub package and the upstream feed clients, the service account,
# the state + web-root directories, the env file, the systemd unit/timer and the
# nginx site.
#
# The hub is not a cPanel host. It has no privileged remediation helper, no /home
# access and no app server on the serving path; nginx serves static files and
# nothing else.
#
# Idempotent: re-running upgrades the code and re-asserts unit/config state without
# touching /etc/pillar-hub/hub.env or any collected data. Safe to re-run after a
# failed run, and safe to re-run after editing the env file.
#
# Usage: install.sh [--dry-run] [--prefix DIR] [--src DIR] [--pillar-src DIR] [--help]

set -eu

PROGRAM=pillar-hub
PREFIX=/opt/pillar-hub
CONF_DIR=/etc/pillar-hub
STATE_DIR=/var/lib/pillar-hub
WEB_ROOT=/var/www/pillar-hub
LOG_DIR=/var/log/pillar-hub
SVC_USER=pillar-hub
SVC_GROUP=pillar-hub
DRY_RUN=0
PILLAR_SRC_OVERRIDE=
SRC_OVERRIDE=

# ---------------------------------------------------------------------------
# output helpers (same shape as Pillar's deploy/install.sh, so the two logs read
# the same way when an operator is installing both)
# ---------------------------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RED=$(printf '\033[31m'); C_GRN=$(printf '\033[32m')
    C_YEL=$(printf '\033[33m'); C_BLU=$(printf '\033[36m')
    C_OFF=$(printf '\033[0m')
else
    C_RED=; C_GRN=; C_YEL=; C_BLU=; C_OFF=
fi

say()  { printf '%s==>%s %s\n' "$C_BLU" "$C_OFF" "$*"; }
ok()   { printf '%s  ok%s %s\n' "$C_GRN" "$C_OFF" "$*"; }
warn() { printf '%swarn%s %s\n' "$C_YEL" "$C_OFF" "$*" >&2; }
die()  { printf '%serr %s %s\n' "$C_RED" "$C_OFF" "$*" >&2; exit 1; }

# run CMD... -- execute, or print when --dry-run is active.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] %s\n' "$*"
        return 0
    fi
    "$@"
}

# A unit that refuses to start must not abort the install.
#
# `set -eu` plus a bare `systemctl enable --now` turns one unhappy unit into exit 1
# after the venv, config and units are all already installed. Start units
# individually, report what did not come up, keep going: everything the install
# promised is on disk, and the unit's own status explains itself.
started_units=
failed_units=
start_unit() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] systemctl enable --now %s\n' "$1"
        return 0
    fi
    if systemctl enable --now "$1" >/dev/null 2>&1; then
        ok "started $1"
        started_units="$started_units $1"
    else
        warn "$1 did not start (see: systemctl status $1)"
        failed_units="$failed_units $1"
    fi
}

usage() {
    cat <<'EOF'
Pillar hub installer -- run this on the HUB server, never on a cPanel host.

Options:
  --dry-run          Print every action without changing the system.
  --prefix DIR       Install prefix for the venv (default: /opt/pillar-hub).
  --src DIR          Pillar-hub source tree (default: two levels above this script).
  --pillar-src DIR   Pillar client source tree to install the feed clients from.
                     Required unless the `pillar` package is already importable in
                     the target venv (e.g. installed from a wheel).
  -h, --help         Show this help.

Environment:
  PILLAR_HUB_SRC     Same as --src.
  PILLAR_SRC         Same as --pillar-src.
  NO_COLOR           Disable coloured output.

The signing private key is NOT installed by this script and must not live on the
hub server. See deploy/hub/README.md.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --prefix)  [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX=$2; shift ;;
        --prefix=*) PREFIX=${1#*=} ;;
        --src)     [ $# -ge 2 ] || die "--src needs a value"; SRC_OVERRIDE=$2; shift ;;
        --src=*)   SRC_OVERRIDE=${1#*=} ;;
        --pillar-src) [ $# -ge 2 ] || die "--pillar-src needs a value"; PILLAR_SRC_OVERRIDE=$2; shift ;;
        --pillar-src=*) PILLAR_SRC_OVERRIDE=${1#*=} ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# locate the source trees
# ---------------------------------------------------------------------------
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# deploy/hub/install.sh -> repo root is two levels up.
SRC=${SRC_OVERRIDE:-${PILLAR_HUB_SRC:-$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)}}
PILLAR_SRC=${PILLAR_SRC_OVERRIDE:-${PILLAR_SRC:-}}

[ -f "$SRC/pyproject.toml" ] || die "no pyproject.toml in $SRC (set --src or PILLAR_HUB_SRC)"

# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------
say "Pillar hub installer (dry-run=$DRY_RUN)"

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "must run as root (try: sudo sh install.sh)"
fi

[ -r /etc/os-release ] || die "/etc/os-release not found; unsupported system"
# shellcheck disable=SC1091
. /etc/os-release
DISTRO_ID=${ID:-unknown}
DISTRO_VER=${VERSION_ID:-unknown}
say "distro: $DISTRO_ID $DISTRO_VER"

# The hub must NOT be installed on a cPanel host. This is a hard refusal, not a
# warning: a hub that quietly co-exists with a customer-facing cPanel install
# contradicts the whole design (spec §1: the hub shares no filesystem with any
# client) and would put the intel-collector's credentials on a host with /home.
if [ -x /usr/local/cpanel/cpanel ]; then
    die "cPanel detected: the hub must run on its own server, not on a cPanel host.
     Install the agent there instead (Pillar/deploy/install.sh)."
fi

PKG_MGR=
if command -v dnf >/dev/null 2>&1; then
    PKG_MGR=dnf
elif command -v apt-get >/dev/null 2>&1; then
    PKG_MGR=apt-get
elif command -v yum >/dev/null 2>&1; then
    PKG_MGR=yum
fi
if [ -n "$PKG_MGR" ]; then
    ok "package manager: $PKG_MGR"
else
    warn "no dnf/apt-get/yum found; dependencies must already be installed"
fi

PYTHON=
for cand in python3.13 python3.12 python3.11 python3; do
    if command -v "$cand" >/dev/null 2>&1; then
        if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
            PYTHON=$cand
            break
        fi
    fi
done
if [ -n "$PYTHON" ]; then
    ok "system python: $PYTHON ($("$PYTHON" -c 'import platform; print(platform.python_version())'))"
else
    warn "no system Python >= 3.11 found; will try to install one"
fi

# ---------------------------------------------------------------------------
# dependencies
# ---------------------------------------------------------------------------
install_pkgs() {
    [ -n "$PKG_MGR" ] || return 0
    case "$PKG_MGR" in
        dnf|yum) run "$PKG_MGR" install -y "$@" ;;
        apt-get) run apt-get update -qq && run apt-get install -y "$@" ;;
    esac
}

if [ -z "$PYTHON" ]; then
    say "installing python3 from the distro"
    case "$PKG_MGR" in
        dnf|yum) install_pkgs python3 python3-pip ;;
        apt-get) install_pkgs python3 python3-venv python3-pip ;;
        *) die "cannot install Python automatically; install python3 >= 3.11" ;;
    esac
    PYTHON=python3
fi

# A venv needs `venv` in the stdlib; Debian/Ubuntu split it out.
if [ "$DRY_RUN" -eq 0 ] && ! "$PYTHON" -c 'import venv' 2>/dev/null; then
    say "installing python3-venv"
    install_pkgs python3-venv || warn "could not install python3-venv"
fi

# ---------------------------------------------------------------------------
# service account
# ---------------------------------------------------------------------------
if id -u "$SVC_USER" >/dev/null 2>&1; then
    ok "user $SVC_USER exists"
else
    say "creating system user $SVC_USER"
    run useradd --system --home-dir "$STATE_DIR" --shell /sbin/nologin \
        --comment "Pillar hub (static threat-intel publisher)" "$SVC_USER"
fi

# ---------------------------------------------------------------------------
# directories
# ---------------------------------------------------------------------------
say "creating directories"
for d in "$PREFIX" "$PREFIX/bin" "$CONF_DIR" "$STATE_DIR" "$STATE_DIR/builds" \
         "$STATE_DIR/yara-rules" "$WEB_ROOT" "$WEB_ROOT/snapshots" \
         "$WEB_ROOT/channels" "$LOG_DIR"; do
    run mkdir -p "$d"
done

# The hub writes its cache and build output here, and it serves the web root, so
# both are owned by the service account. Neither is world-writable.
run chown -R "$SVC_USER:$SVC_GROUP" "$STATE_DIR" "$LOG_DIR"
run chmod 0750 "$STATE_DIR" "$LOG_DIR"
run chown -R "$SVC_USER:$SVC_GROUP" "$WEB_ROOT"
run chmod 0755 "$WEB_ROOT"
# nginx only ever reads the web root; it must not be able to write it.
run chmod 0755 "$WEB_ROOT/snapshots" "$WEB_ROOT/channels"

# SELinux: files created under /var/www inherit var_t, and an unprivileged nginx
# worker is then denied even with correct Unix permissions -- it answers 404.
# Found on the first real AlmaLinux deployment, where publish had succeeded and
# nothing was servable. The label is a persistent fcontext rule, so it survives
# restorecon and a package-level relabel.
if command -v semanage >/dev/null 2>&1; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] semanage fcontext -a -t httpd_sys_content_t "%s(/.*)?"\n' "$WEB_ROOT"
    else
        semanage fcontext -a -t httpd_sys_content_t "$WEB_ROOT(/.*)?" 2>/dev/null ||
            semanage fcontext -m -t httpd_sys_content_t "$WEB_ROOT(/.*)?" 2>/dev/null ||
            warn "could not set the SELinux fcontext for $WEB_ROOT"
        if command -v restorecon >/dev/null 2>&1; then
            restorecon -R "$WEB_ROOT" >/dev/null 2>&1 || warn "restorecon failed on $WEB_ROOT"
        fi
        if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
            ok "SELinux: $WEB_ROOT labelled httpd_sys_content_t"
        fi
    fi
fi
# The env file holds upstream credentials: root-owned, group-readable by the
# service account, never world-readable.
run chown root:"$SVC_GROUP" "$CONF_DIR"
run chmod 0750 "$CONF_DIR"

# ---------------------------------------------------------------------------
# virtualenv + packages
# ---------------------------------------------------------------------------
VENV="$PREFIX/venv"
if [ -x "$VENV/bin/python" ]; then
    ok "venv exists: $VENV"
else
    say "creating venv: $VENV (interpreter: $("$PYTHON" -V 2>&1))"
    run "$PYTHON" -m venv "$VENV"
fi

say "installing the hub"
# The hub is a DATA server. It does not run the Pillar client and must not have
# one installed: collection (the abuse.ch / OTX / YARAify clients) and the
# detection engines the QA gate needs are VENDORED into this package under
# pillar_hub/_vendor/. See pillar_hub/_vendor/README.md.
#
# That is a deliberate architectural boundary, not an accident:
#   - clients pull DATA from this server and never hold an upstream API key;
#   - the hub owns collection, so it is the only thing talking to abuse.ch;
#   - the hub server can therefore be a plain data server with no agent on it.
#
# Installing Pillar here used to be required (pip install --editable), and it
# broke in two ways: a wheel install lost the data files the hub read from the
# checkout, and an editable install meant the hub tracked a working tree that
# another team edits. Vendoring removed both failure modes.
if [ -n "$PILLAR_SRC" ]; then
    warn "--pillar-src is ignored: the hub no longer needs a Pillar checkout."
    warn "Collection and detection code is vendored in pillar_hub/_vendor/."
fi
run "$VENV/bin/pip" install --quiet --upgrade "$SRC"

# Prove the boundary after installing: the hub must import with no 'pillar'
# package present. If this fails, something still reaches for the client package.
if [ "$DRY_RUN" -eq 0 ]; then
    if "$VENV/bin/python" -c 'import pillar_hub.cli' >/dev/null 2>&1; then
        ok "hub imports standalone (no Pillar package required)"
    else
        die "the hub does not import on its own; the vendored layer is broken."
    fi
fi

if [ -x "$VENV/bin/pillar-hub" ]; then
    ok "pillar-hub CLI installed at $VENV/bin/pillar-hub"
else
    warn "$VENV/bin/pillar-hub missing; the collector unit will not start"
fi

# ---------------------------------------------------------------------------
# configuration (never clobbered)
# ---------------------------------------------------------------------------
ENV_FILE="$CONF_DIR/hub.env"
if [ -f "$ENV_FILE" ]; then
    ok "keeping existing $ENV_FILE"
else
    say "creating $ENV_FILE from example"
    EXAMPLE="$SCRIPT_DIR/pillar-hub.env.example"
    if [ -f "$EXAMPLE" ]; then
        run install -m 0640 -o root -g "$SVC_GROUP" "$EXAMPLE" "$ENV_FILE"
    else
        warn "pillar-hub.env.example missing; creating an empty env file"
        run install -m 0640 -o root -g "$SVC_GROUP" /dev/null "$ENV_FILE"
    fi
fi
# Re-assert permissions even when the file already existed.
run chown root:"$SVC_GROUP" "$ENV_FILE"
run chmod 0640 "$ENV_FILE"

# ---------------------------------------------------------------------------
# refuse to continue without the keys publishing needs
# ---------------------------------------------------------------------------
# Two different keys matter here and neither is generated on this host:
#
#  * PILLAR_HUB_PUBLIC_KEYS -- the pinned ed25519 public key(s). Without it the
#    publisher refuses to publish ("refusing to publish a snapshot nobody can
#    verify") and every client would reject the bundle anyway, so an install that
#    finishes without it produces a hub that cannot do its job.
#  * the signalling key path is a PATH, never a key. It is normally unset here
#    because signing happens offline; the check is only that it is not a blob of
#    key material pasted into the env file.
#
# A fresh install therefore stops with instructions instead of leaving a broken hub
# behind. Set PILLAR_HUB_ALLOW_UNCONFIGURED=1 to install anyway (e.g. when rolling
# the env file out with configuration management afterwards).
say "checking the publication keys"

env_value() {
    # env_value KEY FILE -- print the value of KEY, empty if absent.
    sed -n "s|^$1=\(.*\)\$|\1|p" "$2" 2>/dev/null | head -n 1
}

PUBKEYS=
SIGNING_PATH=
if [ -f "$ENV_FILE" ]; then
    PUBKEYS=$(env_value PILLAR_HUB_PUBLIC_KEYS "$ENV_FILE")
    SIGNING_PATH=$(env_value PILLAR_HUB_SIGNING_KEY "$ENV_FILE")
fi

if [ -n "$PUBKEYS" ]; then
    ok "PILLAR_HUB_PUBLIC_KEYS is configured"
elif [ "${PILLAR_HUB_ALLOW_UNCONFIGURED:-0}" = "1" ]; then
    warn "PILLAR_HUB_PUBLIC_KEYS is empty; publishing will refuse until it is set"
else
    cat >&2 <<EOF

$(printf '%s' "$C_RED")err$(printf '%s' "$C_OFF") PILLAR_HUB_PUBLIC_KEYS is not configured in $ENV_FILE.

The publisher re-verifies every snapshot against these pinned ed25519 public
keys, and they are the same keys every client pins. A hub without them can
collect and build but cannot publish.

On your OFFLINE signing machine:
    python -m pillar_hub.cli keygen --out /media/offline/signing.key
    # or, once the CLI is installed:
    pillar-hub keygen --out /media/offline/signing.key
That prints the public key. Paste ONLY the public key here:

    PILLAR_HUB_PUBLIC_KEYS=<base64 public key>

Then re-run this installer. The private key must never be copied to this server.
EOF
    die "refusing to finish an install that cannot publish (set PILLAR_HUB_ALLOW_UNCONFIGURED=1 to override)"
fi

# A signing *path* pointing at something that looks like a key is a red flag: the
# private key does not belong on the hub at all.
if [ -n "$SIGNING_PATH" ]; then
    case "$SIGNING_PATH" in
        *"PRIVATE KEY"*|*"BEGIN"*|*[!a-zA-Z0-9/_.:=@+-]*) PK_AB=1 ;;
        *) PK_AB=0 ;;
    esac
    if [ "$PK_AB" -eq 1 ]; then
        die "PILLAR_HUB_SIGNING_KEY in $ENV_FILE does not look like a path.
     It must be a filesystem path (used only by the offline 'sign' command),
     never key material. Remove it from this server's env file."
    fi
    warn "PILLAR_HUB_SIGNING_KEY is set on this host; signing should run offline."
fi

# ---------------------------------------------------------------------------
# systemd units
# ---------------------------------------------------------------------------
SYSTEMD_DIR=/etc/systemd/system
HAVE_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    HAVE_SYSTEMD=1
else
    warn "systemd not running; units will be installed but not enabled"
fi

say "installing systemd units"
for unit in pillar-hub-collect.service pillar-hub-collect.timer \
            pillar-hub-rules.service pillar-hub-rules.timer; do
    if [ -f "$SCRIPT_DIR/$unit" ]; then
        run install -m 0644 -o root -g root "$SCRIPT_DIR/$unit" "$SYSTEMD_DIR/$unit"
    else
        warn "missing unit file: deploy/hub/$unit"
    fi
done

# ---------------------------------------------------------------------------
# nginx site
# ---------------------------------------------------------------------------
# The web root exists but nginx is what makes it reachable. Do not start nginx here
# (the operator's TLS certificate usually has to be issued first), but do install
# and validate the site so a typo surfaces during the install rather than at 3 a.m.
say "installing the nginx site"
NGINX_SITE=
if [ -d /etc/nginx/conf.d ]; then
    NGINX_SITE=/etc/nginx/conf.d/pillar-hub.conf
elif [ -d /etc/nginx/sites-available ]; then
    NGINX_SITE=/etc/nginx/sites-available/pillar-hub.conf
else
    warn "no /etc/nginx directory; nginx is not installed, skipping the site"
fi

if [ -n "$NGINX_SITE" ]; then
    if [ -f "$SCRIPT_DIR/nginx-pillar-hub.conf" ]; then
        if [ -f "$NGINX_SITE" ]; then
            ok "keeping existing $NGINX_SITE"
        else
            run install -m 0644 -o root -g root "$SCRIPT_DIR/nginx-pillar-hub.conf" "$NGINX_SITE"
        fi
        # Debian/Ubuntu: enable the site with a symlink.
        if [ -d /etc/nginx/sites-enabled ] && [ -z "$(ls -A /etc/nginx/sites-enabled 2>/dev/null || true)" ]; then
            run ln -sf "$NGINX_SITE" /etc/nginx/sites-enabled/pillar-hub.conf
        elif [ -d /etc/nginx/sites-enabled ]; then
            run ln -sf "$NGINX_SITE" /etc/nginx/sites-enabled/pillar-hub.conf
        fi
        if [ "$DRY_RUN" -eq 0 ] && command -v nginx >/dev/null 2>&1; then
            if nginx -t >/dev/null 2>&1; then
                ok "nginx configuration is valid"
            else
                warn "nginx -t failed; fix $NGINX_SITE before reloading nginx"
                nginx -t 2>&1 | sed 's/^/       /' >&2 || true
            fi
        fi
        warn "edit server_name and ssl_certificate in $NGINX_SITE before serving clients"
    else
        warn "missing deploy/hub/nginx-pillar-hub.conf"
    fi
fi

# ---------------------------------------------------------------------------
# enable
# ---------------------------------------------------------------------------
if [ "$HAVE_SYSTEMD" -eq 1 ]; then
    say "enabling the collection timer"
    run systemctl daemon-reload
    # Fire one collection pass now so `status` and a first `build` have data. This
    # is a oneshot: if it fails (no keys yet, upstream down), the timer still runs.
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] systemctl start pillar-hub-collect.service\n'
    elif systemctl start pillar-hub-collect.service >/dev/null 2>&1; then
        ok "first collection pass completed"
    else
        warn "first collection pass failed (see: journalctl -u pillar-hub-collect)"
    fi
    start_unit pillar-hub-collect.timer
    # The rule collector is a SEPARATE, daily timer -- it is never part of
    # `pillar-hub collect`'s default pass, because every source is pinned to a commit
    # SHA and the content cannot change without a human editing sources.toml.
    #
    # It is enabled here anyway: a hub whose first `build` has no curated rules tree
    # ships an empty YARA part, which is a silently worse bundle than one with the
    # curated pack. Set PILLAR_HUB_INSTALL_RULES_TIMER=0 to skip it and drive the
    # collector by hand or from your own automation.
    if [ "${PILLAR_HUB_INSTALL_RULES_TIMER:-1}" != "0" ]; then
        say "seeding the curated rule tree"
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '  [dry-run] systemctl start pillar-hub-rules.service\n'
        elif systemctl start pillar-hub-rules.service >/dev/null 2>&1; then
            ok "first rule collection pass completed"
        else
            warn "first rule pass failed (see: journalctl -u pillar-hub-rules)"
            warn "the first build will then use the legacy flat rules directory, if any"
        fi
        start_unit pillar-hub-rules.timer
    else
        printf '  PILLAR_HUB_INSTALL_RULES_TIMER=0: rules timer skipped\n'
        printf '  enable it later with: systemctl enable --now pillar-hub-rules.timer\n'
    fi
    if [ -n "$failed_units" ]; then
        warn "these units did not start:$failed_units"
        warn "the install itself succeeded; inspect each with: systemctl status <unit>"
    fi
else
    warn "skipped systemctl enable (systemd unavailable)"
fi

# ---------------------------------------------------------------------------
# next steps
# ---------------------------------------------------------------------------
cat <<EOF

$(printf '%s' "$C_GRN")Pillar hub installed.$(printf '%s' "$C_OFF")

The hub is a static-file publisher. It collects intel, builds a snapshot and writes
it into $WEB_ROOT, which nginx serves. Nothing runs on the serving path but nginx.

Next steps, in order (see deploy/hub/README.md for the long form):

  1. Add the upstream keys (both are free):
       ${C_BLU}vi $ENV_FILE${C_OFF}
       PILLAR_HUB_MALWAREBAZAAR_AUTH_KEY=...   # https://auth.abuse.ch/
       PILLAR_HUB_OTX_API_KEY=...              # https://otx.alienvault.com/

  2. Collect:
       ${C_BLU}sudo -u $SVC_USER $PREFIX/venv/bin/pillar-hub collect --once${C_OFF}

  3. Build:
       ${C_BLU}sudo -u $SVC_USER $PREFIX/venv/bin/pillar-hub build --channel stable${C_OFF}

  4. Gate it (must pass before signing):
       ${C_BLU}$PREFIX/venv/bin/pillar-hub qa --snapshot <built dir>${C_OFF}

  5. SIGN IT OFFLINE -- on a different machine, with the private key that must
     never exist on this server:
       ${C_BLU}pillar-hub sign --snapshot <copied dir> --key /media/offline/signing.key${C_OFF}

  6. Publish the signed directory back here:
       ${C_BLU}sudo -u $SVC_USER $PREFIX/venv/bin/pillar-hub publish --snapshot <dir> --channel stable${C_OFF}

  7. Point nginx at a real certificate, then:
       ${C_BLU}nginx -t && systemctl reload nginx${C_OFF}

  Config:  $ENV_FILE  (0640 root:$SVC_GROUP)
  State:   $STATE_DIR
  Web:     $WEB_ROOT  (nginx document root)
  Logs:    journalctl -u pillar-hub-collect -f
EOF

if [ "$DRY_RUN" -eq 1 ]; then
    printf '\n%s(dry run: nothing was changed)%s\n' "$C_YEL" "$C_OFF"
fi
