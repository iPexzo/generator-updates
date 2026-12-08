"""Owner-gated release: treat candidates as bytes and never execute them."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SOURCE = "iPexzo/generator-maintenance-source"
FEED = "iPexzo/generator-updates"
PROD_PUBLIC_MOD_SHA256 = "007bf5a5ca3382ad2faf1558232c0f913bf71352da9a49f703b2dbbb5caf2c97"
PURPOSE = b"GeneratorMaintenancePilot|Win64RuntimeRelease|1\0"
MAGIC = b"GMNE0001"
SIG_LEN = 384
CAP = 8 * 1024 * 1024


class Halt(Exception):
    """Error safe to report without revealing API URLs or credentials."""


def checked(condition, message):
    if not condition:
        raise Halt(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def go(url, token=None, data=None, allow_artifact_redirect=False, limit=CAP + 65536):
    headers = {"User-Agent": "generator-owner-release"}
    if token:
        checked(urllib.parse.urlsplit(url).hostname == "api.github.com", "Refused to send a GitHub credential to another host")
        headers.update(Authorization="Bearer " + token, Accept="application/vnd.github+json",
                       **{"X-GitHub-Api-Version": "2022-11-28"})
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        op = urllib.request.build_opener(NoRedirect())
        req = urllib.request.Request(url, data=data, headers=headers, method="PUT" if data else "GET")
        with op.open(req, timeout=25) as response:
            body = response.read(limit + 1)
            checked(len(body) <= limit, "Downloaded item exceeds the size limit")
            return body
    except urllib.error.HTTPError as e:
        if allow_artifact_redirect and e.code in (301, 302, 303, 307, 308):
            next_url = e.headers.get("Location", "")
            parsed = urllib.parse.urlsplit(next_url)
            host = parsed.hostname or ""
            checked(parsed.scheme == "https" and not parsed.username and parsed.port in (None, 443)
                    and (host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com")),
                    "Artifact redirect not on a trusted GitHub storage host")
            # Signed artifact URL: deliberately do not forward the GitHub token.
            return go(next_url, limit=limit)
        raise Halt(f"GitHub or its artifact service returned HTTP {e.code}") from None
    except (ValueError, TimeoutError, urllib.error.URLError):
        raise Halt("Could not safely reach the GitHub service") from None


def require_runtime(payload):
    checked(512 <= len(payload) <= CAP and payload[:2] == b"MZ", "Expected a bounded Windows runtime")
    pe = struct.unpack_from("<I", payload, 60)[0]
    checked(pe <= len(payload)-24 and payload[pe:pe+4] == b"PE\0\0", "Invalid executable type")
    machine = struct.unpack_from("<H", payload, pe+4)[0]
    flags = struct.unpack_from("<H", payload, pe+22)[0]
    checked(machine == 0x8664 and flags & 0x0002 and not flags & 0x2000, "Expected an x64 Windows executable")


def get_candidate(bundle, expected_sha):
    try:
        with zipfile.ZipFile(io.BytesIO(bundle)) as z:
            items = z.infolist()
            checked(len(items) == 1, "Candidate artifact must contain exactly one file")
            f = items[0]
            kind = stat.S_IFMT(f.external_attr >> 16)
            checked(f.filename == "Generator-Published-Runtime.exe" and f.file_size <= CAP
                    and kind in (0, stat.S_IFREG) and not f.flag_bits & 1,
                    "Unexpected artifact name, type, or size")
            with z.open(f) as source:
                runtime = source.read(CAP+1)
            require_runtime(runtime)
            checked(hashlib.sha256(runtime).hexdigest() == expected_sha, "Candidate does not match the reviewed SHA-256")
            return runtime
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
        raise Halt("Unreadable candidate artifact") from None


def decode_wired(wire):
    checked(wire.startswith(b"GMU1:") and wire.endswith(b"\n"), "Updater format not recognized")
    raw = base64.b64decode(wire[5:-1], validate=True)
    checked(len(raw) >= 16+SIG_LEN and raw[:8] == MAGIC, "Invalid update header")
    rev, n = struct.unpack("<ii", raw[8:16])
    checked(0 < rev < 2147483647 and 0 < n <= CAP and 16+n+SIG_LEN == len(raw), "Invalid update length or version")
    require_runtime(raw[16:16+n])
    return rev, raw[:-SIG_LEN], raw[-SIG_LEN:]


def openssl(*args, stdin=None):
    p = subprocess.run(("openssl", *args), input=stdin, capture_output=True, timeout=15, check=False)
    checked(p.returncode == 0, "Cryptographic operation failed")
    return p.stdout


def signed_text(private_pem, public_pin, current_text, payload, requested_version):
    require_runtime(payload)
    with tempfile.TemporaryDirectory(prefix="generator-sign-") as directory:
        directory = Path(directory)
        key, public, sigfile = (directory / x for x in ("key","public","candidate.sig"))
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(private_pem)
        modulus_text = openssl("rsa", "-in", str(key), "-noout", "-modulus", "-passin", "pass:")
        match = re.fullmatch(rb"Modulus=([A-Fa-f0-9]{768})\s*",modulus_text)
        checked(match and hashlib.sha256(bytes.fromhex(match[1].decode())).hexdigest() == public_pin,
                "Signer does not match the public key already trusted by installed apps")
        public.write_bytes(openssl("pkey", "-in", str(key), "-pubout", "-passin", "pass:"))
        current_version, old_message, old_sig = decode_wired(current_text)
        checked(requested_version == current_version + 1, "Version must be exactly one higher than the active release")
        sigfile.write_bytes(old_sig)
        openssl("dgst", "-sha256", "-verify", str(public), "-signature", str(sigfile), stdin=PURPOSE + old_message)
        message = MAGIC + struct.pack("<ii", requested_version, len(payload)) + payload
        sig = openssl("dgst", "-sha256", "-sign", str(key), "-passin", "pass:", stdin=PURPOSE + message)
        checked(len(sig) == SIG_LEN, "Unexpected signature length")
        sigfile.write_bytes(sig)
        openssl("dgst", "-sha256", "-verify", str(public), "-signature", str(sigfile), stdin=PURPOSE + message)
        return b"GMU1:" + base64.b64encode(message + sig) + b"\n"


def main():
    checked(os.getenv("GITHUB_REPOSITORY") == FEED and os.getenv("GITHUB_REF") == "refs/heads/main"
            and os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.getenv("GITHUB_ACTOR_ID") == "207442619", "This is an owner-only publish on the distribution repository")
    artifact_id = os.environ["GM_ARTIFACT_ID"]
    expected_sha = os.environ["GM_RUNTIME_SHA256"].strip().lower()
    version = os.environ["GM_VERSION"]
    checked(re.fullmatch(r"[1-9][0-9]{0,19}", artifact_id) and re.fullmatch(r"[a-f0-9]{64}", expected_sha)
            and re.fullmatch(r"[1-9][0-9]{0,8}", version), "Artifact ID, version or reviewed digest is invalid")
    source_token = os.environ.pop("GM_SOURCE_READ_TOKEN")
    release_token = os.environ.pop("GM_FEED_TOKEN")
    private = os.environ.pop("GM_RELEASE_SIGNING_PEM").encode()
    source_api = f"https://api.github.com/repos/{SOURCE}/actions/artifacts/{artifact_id}"
    details = json.loads(go(source_api, token=source_token, limit=65536))
    checked(details.get("name") == "generator-runtime-unsigned" and not details.get("expired"),
            "Candidate artifact is missing, expired, or not the expected build output")
    payload = get_candidate(go(source_api + "/zip", token=source_token, allow_artifact_redirect=True), expected_sha)
    target = f"https://api.github.com/repos/{FEED}/contents/update.txt"
    prev = json.loads(go(target + "?ref=main", token=release_token, limit=1_500_000))
    checked(re.fullmatch(r"[a-f0-9]{40}", prev.get("sha", "")) and prev.get("encoding") == "base64",
            "Could not securely identify the current release file")
    wire = signed_text(private, PROD_PUBLIC_MOD_SHA256, base64.b64decode(prev["content"]), payload, int(version))
    checked(len(wire) <= 900_000, "Candidate is too large for the single-file distribution channel")
    result = json.loads(go(target, token=release_token, data=json.dumps({
        "message": f"Publish approved Generator Maintenance v{int(version)}",
        "branch": "main", "sha": prev["sha"], "content": base64.b64encode(wire).decode(),
    }).encode(),limit=65536))
    expected_blob = hashlib.sha1(f"blob {len(wire)}\0".encode()+wire).hexdigest()
    checked(result.get("content", {}).get("sha") == expected_blob, "Publish receipt did not match the signed file; inspect the feed before retrying")
    print("Published version", int(version), "with signed file SHA-256", hashlib.sha256(wire).hexdigest())


if __name__ == "__main__":
    try:
        main()
    except Halt as e:
        raise SystemExit(str(e)) from None
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
        raise SystemExit("Publish stopped: missing setup or invalid release input. Review configuration without printing credentials.") from None
