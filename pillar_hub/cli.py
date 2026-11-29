"""``pillar-hub`` command line.

The full lifecycle of a snapshot is deliberately split into separate commands so
each one can run in a different trust domain:

    collect  --network, upstream keys, writes only the hub cache DB
    build    --local, turns the cache into a snapshot directory
    qa       --local, refuses to let a bad snapshot go any further
    sign     --OFFLINE, the only command that touches the private key
    publish  --local, moves a signed snapshot into the web root
    prune    --local, removes old snapshots no channel points at

That split is the point of the design (``PILLAR-HUB-AGENTS.md`` §6): a
compromised hub server holds a public key and unsigned build output, never the
signing key. ``sign`` therefore needs no network and no web root, so it can run
on a laptop or in a protected CI step instead.

Every command exits non-zero on failure, because these run from systemd units
and a CI gate that must not continue past a red QA result.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer

from pillar_common.bundle import (
    MANIFEST_FILE,
    BundleError,
    generate_keypair,
    load_private_key,
    load_public_keys,
    public_key_b64,
    save_private_key,
    sign_snapshot_dir,
    verify_snapshot_dir,
)
from pillar_hub import __version__
from pillar_hub.logging import level_from_name, setup_hub_logging
from pillar_hub.settings import HubSettings, load_hub_settings

app = typer.Typer(
    help="Pillar hub — collect threat intel, build and publish signed bundles",
    no_args_is_help=True,
)

collect_app = typer.Typer(help="Collect from upstream feeds")
app.add_typer(collect_app, name="collect")

#: Snapshot name prefixes the builder and publisher use.
SNAPSHOT_PREFIX = "snapshots"


def _settings(env_file: str) -> HubSettings:
    """Load settings and configure logging (every command needs both)."""
    settings = load_hub_settings(env_file or None)
    setup_hub_logging(settings, level_from_name(settings.log_level))
    return settings


def _fail(message: str) -> typer.Exit:
    """Print an error to stderr and build the exit for the caller to raise."""
    typer.secho(f"error: {message}", fg=typer.colors.RED, err=True)
    return typer.Exit(code=1)


def _echo_json(payload: object) -> None:
    typer.echo(json.dumps(payload, indent=2, sort_keys=True, default=str))


# ---------------------------------------------------------------------------
# collect
# ---------------------------------------------------------------------------


def _run_collect(settings: HubSettings, *, forever: bool) -> None:
    from pillar_hub._vendor.intel.cache import IntelCache
    from pillar_hub.collector import HubCollector

    settings.ensure_dirs()
    cache = IntelCache(settings.resolved_cache_db)
    try:
        hub = HubCollector(settings, cache)
        if forever:
            hub.run_forever()
        else:
            _echo_json(hub.sync_once())
    finally:
        cache.close()


def _run_collect_rules(settings: HubSettings) -> None:
    """Collect the pinned PHP/WordPress YARA sources into the structured tree.

    Deliberately a **separate** path from the feed collection: the rule tree is a
    pinned, deterministic artifact (see ``pillar_hub/collect/rules/sources.toml``)
    and a source of supply-chain risk, so it is never pulled implicitly by a feed
    cycle. An operator (or the opt-in timer) asks for it by name.
    """
    from pillar_hub.collect.rules.collector import CollectError, collect_rules

    settings.ensure_dirs()
    try:
        report = collect_rules(
            rules_dir=settings.resolved_rules_dir,
            # Without a cache dir every run re-downloads ~8 MB from four hosts.
            # The pin is part of the cache key and the archive digest is verified
            # on each hit (``fetch._cache_is_intact``), so a cached archive is a
            # verified one, not a trusted one.
            cache_dir=settings.state_dir / "rules-cache",
        )
    except CollectError as exc:
        # A collect failure must be loud: an empty tree would silently make the
        # next build ship a snapshot with no external rules at all.
        raise _fail(f"rule collection failed: {exc}") from exc
    _echo_json(report.as_dict())
    if not report.ok:
        raise _fail(
            "rule collection produced no usable tree "
            f"(files={report.total_files}, "
            f"compile_unavailable={report.compile_unavailable})"
        )


@collect_app.callback(invoke_without_command=True)
def collect(
    once: bool = typer.Option(  # noqa: B008
        True,
        "--once/--forever",
        help="Run one pass (default) or keep collecting on the configured interval.",
    ),
    only: str = typer.Option(
        "",
        "--only",
        help="Restrict the pass to one collector: 'rules' (pinned YARA sources).",
    ),
    env_file: str = typer.Option("", "--env-file", help="Explicit .env file to load."),  # noqa: B008
) -> None:
    """Run feed syncs into the hub-local cache."""
    settings = _settings(env_file)
    if only:
        if only != "rules":
            raise _fail(f"unknown --only value {only!r}; the only supported value is 'rules'")
        if not once:
            raise _fail("--only rules is a single pass; it has no --forever mode")
        _run_collect_rules(settings)
        return
    _run_collect(settings, forever=not once)



# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------


@app.command()
def build(
    version: int = typer.Option(  # noqa: B008
        0,
        "--version",
        help="Snapshot version (default: one above the highest already built).",
    ),
    channel: str = typer.Option("", "--channel", help="stable (default) or canary."),  # noqa: B008
    output: str = typer.Option("", "--output", help="Override the build root."),  # noqa: B008
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Build a snapshot directory from the hub cache."""
    from pillar_hub._vendor.intel.cache import IntelCache
    from pillar_hub.builder import Builder, existing_versions

    settings = _settings(env_file)
    settings.ensure_dirs()
    output_root = Path(output) if output else settings.resolved_build_root
    # Default version: one above the highest already built, so a rebuild without
    # an explicit --version never tries to overwrite an immutable snapshot.
    chosen = version or (max(existing_versions(output_root), default=0) + 1)

    cache = IntelCache(settings.resolved_cache_db)
    try:
        result = Builder(settings, cache).build(
            version=chosen,
            channel=channel or settings.channel,
            output_root=Path(output) if output else None,
        )
    except BundleError as exc:
        raise _fail(str(exc)) from exc
    finally:
        cache.close()

    # The builder already wrote the canonical manifest bytes; never rewrite them
    # here, or the bytes that get signed could differ from the bytes it wrote.
    typer.echo(f"built v{result.version} -> {result.snapshot_dir}")
    _echo_json({k: v for k, v in sorted(result.part_sizes.items())})


# ---------------------------------------------------------------------------
# qa
# ---------------------------------------------------------------------------


@app.command()
def qa(
    snapshot: str = typer.Option(..., "--snapshot", help="Snapshot directory to check."),  # noqa: B008
    previous: str = typer.Option("", "--previous", help="Previous snapshot dir for sanity checks."),  # noqa: B008
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Gate a built snapshot; exits non-zero when the snapshot must not ship."""
    from pillar_hub.qa import QaGate, load_snapshot_result

    settings = _settings(env_file)
    snapshot_dir = Path(snapshot)
    if not (snapshot_dir / MANIFEST_FILE).is_file():
        raise _fail(f"{snapshot_dir} has no {MANIFEST_FILE}; run `pillar-hub build` first")

    try:
        result = load_snapshot_result(snapshot_dir)
        previous_result = load_snapshot_result(Path(previous)) if previous else None
        report = QaGate(
            settings,
            corpus_dir=settings.qa_benign_corpus_dir,
            previous=previous_result,
        ).check(result)
    except BundleError as exc:
        raise _fail(str(exc)) from exc

    _echo_json(
        {
            "ok": report.ok,
            "checks": report.checks,
            "failures": report.failures,
            "benign_corpus_files": report.benign_corpus_files,
            "benign_malicious_verdicts": report.benign_malicious_verdicts,
        }
    )
    if not report.ok:
        typer.secho("QA gate FAILED — snapshot must not be published", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    typer.secho("QA gate passed", fg=typer.colors.GREEN)


# ---------------------------------------------------------------------------
# sign / verify
# ---------------------------------------------------------------------------


@app.command()
def sign(
    snapshot: str = typer.Option(..., "--snapshot", help="Snapshot directory to sign."),  # noqa: B008
    key: str = typer.Option("", "--key", help="Private key path (default: PILLAR_HUB_SIGNING_KEY)."),  # noqa: B008
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Sign a snapshot's manifest. Run this OFFLINE."""
    settings = _settings(env_file)
    key_path = Path(key) if key else settings.signing_key
    if key_path is None:
        raise _fail("no signing key: pass --key or set PILLAR_HUB_SIGNING_KEY")
    try:
        private = load_private_key(key_path)
        target = sign_snapshot_dir(Path(snapshot), private)
    except BundleError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"signed {snapshot} -> {target}")
    typer.echo(f"public key: {public_key_b64(private)}")


@app.command()
def verify(
    snapshot: str = typer.Option(..., "--snapshot", help="Snapshot directory to verify."),  # noqa: B008
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Verify a snapshot's signature and every part's hash."""
    settings = _settings(env_file)
    if not settings.public_keys:
        raise _fail("no pinned public keys: set PILLAR_HUB_PUBLIC_KEYS")
    try:
        keys = load_public_keys(settings.public_keys)
        manifest = verify_snapshot_dir(Path(snapshot), keys)
    except BundleError as exc:
        raise _fail(str(exc)) from exc
    typer.secho(f"verified v{manifest.version} ({len(manifest.parts)} parts)", fg=typer.colors.GREEN)


# ---------------------------------------------------------------------------
# publish / prune / rollback
# ---------------------------------------------------------------------------


@app.command()
def publish(
    snapshot: str = typer.Option(..., "--snapshot", help="Signed snapshot directory."),  # noqa: B008
    channel: str = typer.Option("", "--channel", help="Channel to point at this version."),  # noqa: B008
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Publish a signed snapshot and move the channel pointer last."""
    from pillar_hub.publisher import Publisher, PublishError
    from pillar_hub.qa import load_snapshot_result

    settings = _settings(env_file)
    try:
        result = load_snapshot_result(Path(snapshot))
        destination = Publisher(settings).publish(result, channel=channel or settings.channel)
    except PublishError as exc:
        raise _fail(f"refusing to publish: {exc}") from exc
    except BundleError as exc:
        raise _fail(str(exc)) from exc
    typer.secho(f"published v{result.version} -> {destination}", fg=typer.colors.GREEN)


@app.command()
def rollback(
    channel: str = typer.Option(..., "--channel"),  # noqa: B008
    version: int = typer.Option(..., "--version", help="Version to point the channel back at."),  # noqa: B008
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Point a channel back at an already-published version."""
    from pillar_hub.publisher import Publisher

    settings = _settings(env_file)
    try:
        Publisher(settings).rollback(channel, version)
    except BundleError as exc:
        raise _fail(str(exc)) from exc
    typer.secho(f"{channel} -> v{version}", fg=typer.colors.GREEN)


@app.command()
def prune(
    keep: int = typer.Option(0, "--keep", help="Snapshots to retain (default from settings)."),  # noqa: B008
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Remove old snapshots that no channel points at."""
    from pillar_hub.publisher import Publisher

    settings = _settings(env_file)
    removed = Publisher(settings).prune(keep=keep or settings.retain_snapshots)
    _echo_json({"removed": removed})


# ---------------------------------------------------------------------------
# status / keygen
# ---------------------------------------------------------------------------


@app.command()
def status(
    env_file: str = typer.Option("", "--env-file"),  # noqa: B008
) -> None:
    """Show channel pointers, published versions and feed sync state."""
    from pillar_hub._vendor.intel.cache import IntelCache

    settings = _settings(env_file)
    web_root = settings.web_root
    channels: dict[str, object] = {}
    for pointer in sorted((web_root / "channels").glob("*.json")):
        try:
            channels[pointer.stem] = json.loads(pointer.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            channels[pointer.stem] = f"unreadable: {exc}"
    published = (
        sorted(p.name for p in (web_root / SNAPSHOT_PREFIX).iterdir() if p.is_dir())
        if (web_root / SNAPSHOT_PREFIX).is_dir()
        else []
    )
    sync_state: dict[str, object] = {}
    if settings.resolved_cache_db.is_file():
        cache = IntelCache(settings.resolved_cache_db)
        try:
            sync_state = {
                name: {"last_sync": stamp, "items": items}
                for name, (stamp, items) in cache.sync_state().items()
            }
        finally:
            cache.close()
    _echo_json(
        {
            "version": __version__,
            "web_root": str(web_root),
            "channels": channels,
            "published": published,
            "sync_state": sync_state,
            "signing_key_configured": settings.signing_key is not None,
            "public_keys_configured": bool(settings.public_keys),
        }
    )


@app.command()
def keygen(
    out: str = typer.Option(..., "--out", help="Where to write the private key (never commit it)."),  # noqa: B008
) -> None:
    """Generate an ed25519 signing keypair; prints only the public key."""
    path = Path(out)
    try:
        key = generate_keypair()
        save_private_key(key, path)
    except BundleError as exc:
        raise _fail(str(exc)) from exc
    typer.secho(f"private key written to {path} (mode 0600) — keep it OFFLINE", fg=typer.colors.YELLOW)
    typer.echo(f"public key: {public_key_b64(key)}")
    typer.echo("pin this in every client: PILLAR_HUB_PUBKEYS=<public key>")


@app.command()
def version() -> None:
    """Print the hub version."""
    typer.echo(f"pillar-hub {__version__}")


def main() -> None:
    """Entry point wrapper used by the console script."""
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
