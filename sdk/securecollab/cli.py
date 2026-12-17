# SPDX-License-Identifier: Apache-2.0
"""Click CLI. Also usable as argparse-compatible `python -m securecollab.cli`."""
from __future__ import annotations

import getpass
import json
import os
import sys

import click

from .audit import verify_audit_trail, write_local_audit
from .crypto import generate_key_share
from .exceptions import SecureCollabSDKError
from .http import api_login
from .ops import (
    analyze_local_schema,
    compute_decryption_share,
    encrypt_and_upload,
    finalize_job,
    generate_study_report,
    join_study,
    run_dry_run,
    submit_study_key,
    verify_study_public_key,
)
from .schema import negotiate_schema


@click.group()
@click.option("--api-url", default="http://localhost:8000", envvar="SECURECOLLAB_API_URL", help="API base URL")
@click.pass_context
def cli(ctx, api_url):
    """SecureCollab SDK — local encryption and multi-party study workflow."""
    ctx.ensure_object(dict)
    ctx.obj["api_url"] = api_url


@cli.command("generate-key")
@click.option("--email", required=True, help="E-mail of the institution")
def generate_key(email):
    """Generate a local CKKS key pair; secret is Fernet-wrapped on disk."""
    r = generate_key_share(email, _key_password())
    write_local_audit(email, "key_share_generated", {
        "key_fingerprint": r["key_fingerprint"],
        "secret_key_file": r["secret_key_file"],
    })
    click.echo(f"Key fingerprint: {r['key_fingerprint']}")
    click.echo(f"Public key:      {r['public_key_file']}")
    click.echo(f"Secret key:      {r['secret_key_file']} (never send this file)")


def _key_password() -> str:
    """Ask for the key password. SECURECOLLAB_KEY_PASSWORD is for scripts."""
    return os.environ.get("SECURECOLLAB_KEY_PASSWORD") or getpass.getpass("Password of the secret key: ")


@cli.command("login")
@click.option("--email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def login(ctx, email, api_base_url):
    """Log in. The token is stored for the later commands of this e-mail."""
    password = os.environ.get("SECURECOLLAB_PASSWORD") or getpass.getpass("Account password: ")
    api_login(api_base_url or ctx.obj["api_url"], email, password)
    click.echo(f"Logged in as {email}")


@cli.command("submit-key")
@click.option("--study-id", required=True)
@click.option("--email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def submit_key(ctx, study_id, email, api_base_url):
    """Creator only: give the study its public key."""
    r = submit_study_key(study_id, email, api_base_url or ctx.obj["api_url"], _key_password())
    click.echo(f"Study key fingerprint: {r['public_key_fingerprint']} (study is {r['status']})")


@cli.command("join")
@click.option("--study-id", required=True)
@click.option("--invite-code", required=True)
@click.option("--institution", required=True, help="Name of the institution")
@click.option("--email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def join(ctx, study_id, invite_code, institution, email, api_base_url):
    """Join a study with an invite code."""
    r = join_study(
        study_id, email, institution, invite_code, api_base_url or ctx.obj["api_url"], _key_password()
    )
    click.echo(f"Joined study {study_id} (study is {r['status']})")


@cli.command("finalize")
@click.option("--job-id", required=True)
@click.option("--email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def finalize(ctx, job_id, email, api_base_url):
    """Decrypt a released result locally. Needs the key of the study creator."""
    r = finalize_job(job_id, email, api_base_url or ctx.obj["api_url"], _key_password())
    click.echo(json.dumps(r, indent=2))


@cli.command("verify-study")
@click.option("--study-id", required=True)
@click.option("--url", "api_base_url", required=False)
@click.option("--email", default="")
@click.pass_context
def verify_study(ctx, study_id, api_base_url, email):
    """Verify the study public-key fingerprint locally."""
    url = api_base_url or ctx.obj["api_url"]
    r = verify_study_public_key(study_id, url, email=email)
    click.echo(f"Verified: {r.get('verified')}")
    click.echo(f"Fingerprint: {r.get('fingerprint', '')}")
    if r.get("key_model"):
        click.echo(f"Key model: {r['key_model']}")
    if r.get("error"):
        click.echo(f"Note: {r['error']}")


@cli.command("upload")
@click.option("--csv", "csv_path", required=True, type=click.Path(exists=True))
@click.option("--study-id", required=True)
@click.option("--email", "institution_email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def upload(ctx, csv_path, study_id, institution_email, api_base_url):
    """Encrypt a CSV under the study public key and upload the JSON bundle."""
    url = api_base_url or ctx.obj["api_url"]
    r = encrypt_and_upload(csv_path, study_id, institution_email, url)
    click.echo(f"Commitment hash: {r.get('commitment_hash', '')}")
    click.echo(f"Confirmed by the server: {r.get('verified')}")
    click.echo(f"Encrypted columns: {r.get('columns_encrypted', [])}")
    if r.get("error"):
        click.echo(f"Error: {r['error']}", err=True)
        sys.exit(1)


@cli.command("decrypt-share")
@click.option("--study-id", required=True)
@click.option("--job-id", required=True)
@click.option("--email", "institution_email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def decrypt_share(ctx, study_id, job_id, institution_email, api_base_url):
    """Authorize release of the encrypted result blob."""
    url = api_base_url or ctx.obj["api_url"]
    r = compute_decryption_share(study_id, job_id, institution_email, url, password=_key_password())
    click.echo(f"Share submitted: {r.get('share_submitted')}")
    click.echo(f"Job ID: {r.get('job_id', '')}")
    if r.get("error"):
        click.echo(f"Error: {r['error']}", err=True)
        sys.exit(1)


@cli.command("verify-audit")
@click.option("--study-id", required=True)
@click.option("--url", "api_base_url", required=False)
@click.option("--email", "institution_email", default="")
@click.pass_context
def verify_audit(ctx, study_id, api_base_url, institution_email):
    """Verify the server audit chain locally."""
    url = api_base_url or ctx.obj["api_url"]
    r = verify_audit_trail(study_id, url, institution_email)
    click.echo(f"Chain valid: {r.get('chain_valid')}")
    click.echo(f"Own uploads verified: {r.get('own_entries_verified')}")
    click.echo(f"Entries: {r.get('total_entries')}")
    for a in r.get("anomalies", []):
        click.echo(f"Anomaly: {a}")
    if not (r.get("chain_valid") and r.get("own_entries_verified")):
        sys.exit(1)


@cli.command("generate-report")
@click.option("--study-id", required=True)
@click.option("--url", "api_base_url", required=False)
@click.option("--email", "institution_email", default="")
@click.pass_context
def generate_report(ctx, study_id, api_base_url, institution_email):
    url = api_base_url or ctx.obj["api_url"]
    path = generate_study_report(study_id, url, institution_email)
    click.echo(f"Report written: {path}")


@cli.command("analyze-schema")
@click.option("--csv", "csv_path", required=True, type=click.Path(exists=True))
def analyze_schema(csv_path):
    r = analyze_local_schema(csv_path)
    if r.get("error"):
        click.echo(f"Error: {r['error']}", err=True)
        sys.exit(1)
    click.echo("Columns found (local only, nothing is sent):")
    for c in r.get("columns", []):
        rng = c.get("range")
        rng_s = f"{rng[0]}-{rng[1]}" if rng else "—"
        click.echo(f"  {c['name']} ({c['type']}, {rng_s}, {c.get('null_pct', 0)}% missing)")


@cli.command("negotiate-schema")
@click.option("--csv", "csv_path", required=True, type=click.Path(exists=True))
@click.option("--study-id", required=True)
@click.option("--email", "institution_email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def negotiate(ctx, csv_path, study_id, institution_email, api_base_url):
    url = api_base_url or ctx.obj["api_url"]
    r = negotiate_schema(csv_path, study_id, institution_email, url)
    write_local_audit(
        institution_email,
        "schema_negotiated",
        {"study_id": study_id, "compatible": r.get("compatible"), "issue_count": len(r.get("issues", []))},
    )
    click.echo(f"Compatible: {r.get('compatible')}")
    click.echo(f"Approved mappings: {r.get('approved_mappings', [])}")
    for i in r.get("issues", []):
        click.echo(f"  ✗ {i}")
    for w in r.get("warnings", []):
        click.echo(f"  ⚠ {w}")


@cli.command("dry-run")
@click.option("--csv", "csv_path", required=True, type=click.Path(exists=True))
@click.option("--study-id", required=True)
@click.option("--email", "institution_email", required=True)
@click.option("--url", "api_base_url", required=False)
@click.pass_context
def dry_run(ctx, csv_path, study_id, institution_email, api_base_url):
    url = api_base_url or ctx.obj["api_url"]
    r = run_dry_run(csv_path, study_id, institution_email, url)
    click.echo(f"Schema valid: {r.get('schema_valid')}")
    for i in r.get("issues", []):
        click.echo(f"  {i}")


def main():
    """Entry point for console_scripts and `python -m`."""
    try:
        cli(obj={})
    except (SecureCollabSDKError, FileNotFoundError) as e:
        click.echo(f"Error: {e}", err=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
