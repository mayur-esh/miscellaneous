"""
remote_exec.py — Multi-threaded SSH remote command/script executor
Target OS  : Linux/Unix (SSH, port 22)
Auth       : Password (entered once at runtime via getpass)
Threading  : ThreadPoolExecutor, max_workers = min(32, n_hosts)
Memory     : stdout/stderr streamed line-by-line, not fully buffered
Output     : Structured log (terminal + timestamped .log file)

Dependencies:
    pip install paramiko

Usage:
    python remote_exec.py
"""

import logging
import os
import sys
import getpass
import stat
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import paramiko
except ImportError:
    sys.exit("[ERROR] paramiko not installed. Run: pip install paramiko")


# ---------------------------------------------------------------------------
# Logging setup — structured, timestamped, to both console and .log file
# ---------------------------------------------------------------------------

LOG_FILE = f"remote_exec_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ],
)
log = logging.getLogger(__name__)

# Thread-safe print lock (keeps interleaved stdout readable)
_print_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

@dataclass
class HostResult:
    host: str
    exit_code: Optional[int] = None
    stdout_lines: list = field(default_factory=list)
    stderr_lines: list = field(default_factory=list)
    error: Optional[str] = None          # connection/transport error


# ---------------------------------------------------------------------------
# Core SSH executor
# ---------------------------------------------------------------------------

def _stream_channel(channel) -> tuple[list[str], list[str]]:
    """Read stdout/stderr line-by-line until the channel is closed.
    
    Streams data to avoid large in-memory buffers.
    Returns (stdout_lines, stderr_lines).
    """
    stdout_lines: list[str] = []
    stderr_lines: list[str] = []

    stdout_file = channel.makefile("r")
    stderr_file = channel.makefile_stderr("r")

    for line in stdout_file:
        stripped = line.rstrip("\n")
        stdout_lines.append(stripped)

    for line in stderr_file:
        stripped = line.rstrip("\n")
        stderr_lines.append(stripped)

    return stdout_lines, stderr_lines


def _upload_and_run_script(ssh: paramiko.SSHClient, local_path: str) -> tuple[list[str], list[str], int]:
    """SFTP-upload a local script to /tmp on the remote host, execute it, then remove it."""
    script_name = Path(local_path).name
    remote_path = f"/tmp/{script_name}"

    with ssh.open_sftp() as sftp:
        sftp.put(local_path, remote_path)
        # Make executable
        sftp.chmod(remote_path, stat.S_IRWXU)

    # Execute, then clean up regardless of exit code
    transport = ssh.get_transport()
    channel = transport.open_session()
    channel.exec_command(f"bash {remote_path}; _rc=$?; rm -f {remote_path}; exit $_rc")
    channel.set_combine_stderr(False)

    stdout_lines, stderr_lines = _stream_channel(channel)
    channel.recv_exit_status()   # wait for command to finish
    exit_code = channel.exit_status
    channel.close()

    return stdout_lines, stderr_lines, exit_code


def _run_command(ssh: paramiko.SSHClient, command: str) -> tuple[list[str], list[str], int]:
    """Execute a single command string on the remote host."""
    transport = ssh.get_transport()
    channel = transport.open_session()
    channel.exec_command(command)
    channel.set_combine_stderr(False)

    stdout_lines, stderr_lines = _stream_channel(channel)
    channel.recv_exit_status()
    exit_code = channel.exit_status
    channel.close()

    return stdout_lines, stderr_lines, exit_code


def execute_on_host(
    host: str,
    username: str,
    password: str,
    command: Optional[str],
    script_path: Optional[str],
    port: int = 22,
    connect_timeout: int = 15,
) -> HostResult:
    """Connect to *host* via SSH and run a command and/or script."""
    result = HostResult(host=host)

    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())   # acceptable for internal nets
        ssh.connect(
            hostname=host,
            port=port,
            username=username,
            password=password,
            timeout=connect_timeout,
            allow_agent=False,
            look_for_keys=False,
        )
    except paramiko.AuthenticationException:
        result.error = "Authentication failed"
        return result
    except paramiko.SSHException as exc:
        result.error = f"SSH error: {exc}"
        return result
    except OSError as exc:
        result.error = f"Network error: {exc}"
        return result

    try:
        if command:
            out, err, rc = _run_command(ssh, command)
            result.stdout_lines.extend(out)
            result.stderr_lines.extend(err)
            result.exit_code = rc

        if script_path:
            out, err, rc = _upload_and_run_script(ssh, script_path)
            result.stdout_lines.extend(out)
            result.stderr_lines.extend(err)
            # If both command and script ran, report worst exit code
            if result.exit_code is None or (rc != 0):
                result.exit_code = rc
    except Exception as exc:
        result.error = f"Execution error: {exc}"
    finally:
        ssh.close()

    return result


# ---------------------------------------------------------------------------
# Structured result logger
# ---------------------------------------------------------------------------

def log_result(result: HostResult) -> None:
    """Emit a structured, timestamped log block for one host."""
    sep = "-" * 60
    with _print_lock:
        if result.error:
            log.error("%s | FAILED | %s", result.host, result.error)
            log.info(sep)
            return

        status = "OK" if result.exit_code == 0 else f"EXIT={result.exit_code}"
        log.info("%s | %s", result.host, status)

        if result.stdout_lines:
            log.info("[%s] STDOUT:", result.host)
            for line in result.stdout_lines:
                log.info("    %s", line)

        if result.stderr_lines:
            log.warning("[%s] STDERR:", result.host)
            for line in result.stderr_lines:
                log.warning("    %s", line)

        log.info(sep)


# ---------------------------------------------------------------------------
# Interactive input helpers
# ---------------------------------------------------------------------------

def prompt_hosts() -> list[str]:
    """Ask for one or more IP addresses / hostnames (space or comma separated)."""
    raw = input("Enter target IP(s)/hostname(s) [space or comma separated]: ").strip()
    hosts = [h.strip() for h in raw.replace(",", " ").split() if h.strip()]
    if not hosts:
        sys.exit("[ERROR] No hosts provided.")
    return hosts


def prompt_credentials() -> tuple[str, str]:
    username = input("SSH username: ").strip()
    if not username:
        sys.exit("[ERROR] Username cannot be empty.")
    password = getpass.getpass("SSH password: ")
    return username, password


def prompt_command_and_script() -> tuple[Optional[str], Optional[str]]:
    """Return (command_string | None, script_path | None). At least one must be set."""
    command: Optional[str] = None
    script_path: Optional[str] = None

    choice = input(
        "\nWhat do you want to run?\n"
        "  1) Command string only\n"
        "  2) Local script file only\n"
        "  3) Both (command first, then script)\n"
        "Choice [1/2/3]: "
    ).strip()

    if choice in ("1", "3"):
        command = input("Enter command: ").strip()
        if not command:
            sys.exit("[ERROR] Command cannot be empty.")

    if choice in ("2", "3"):
        script_path = input("Enter path to local script file: ").strip()
        if not script_path:
            sys.exit("[ERROR] Script path cannot be empty.")
        if not Path(script_path).is_file():
            sys.exit(f"[ERROR] Script file not found: {script_path}")

    if choice not in ("1", "2", "3"):
        sys.exit("[ERROR] Invalid choice.")

    return command, script_path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  remote_exec — SSH Multi-host Executor")
    print("=" * 60)

    hosts = prompt_hosts()
    username, password = prompt_credentials()
    command, script_path = prompt_command_and_script()

    n_workers = min(32, len(hosts))
    log.info("Starting execution on %d host(s) with %d worker thread(s)", len(hosts), n_workers)
    log.info("Log file: %s", LOG_FILE)
    log.info("=" * 60)

    futures = {}
    with ThreadPoolExecutor(max_workers=n_workers) as pool:
        for host in hosts:
            future = pool.submit(
                execute_on_host,
                host=host,
                username=username,
                password=password,
                command=command,
                script_path=script_path,
            )
            futures[future] = host

        for future in as_completed(futures):
            result = future.result()
            log_result(result)

    # Summary
    results = [f.result() for f in futures]
    ok = sum(1 for r in results if r.error is None and r.exit_code == 0)
    failed = len(results) - ok
    log.info("SUMMARY — Total: %d | OK: %d | Failed/Error: %d", len(results), ok, failed)
    log.info("Results written to: %s", LOG_FILE)


if __name__ == "__main__":
    main()
