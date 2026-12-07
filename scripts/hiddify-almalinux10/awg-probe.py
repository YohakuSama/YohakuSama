#!/usr/bin/env python3
"""Isolated AmneziaWG handshake/forwarding probe for the pinned Hiddify CLI."""
import contextlib
import http.server
import importlib.util
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

P = pathlib.Path
SCRIPT = P(__file__).resolve()


def installer():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("installer", SCRIPT.with_name("hiddify-private-deploy.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_for(proc, ready):
    for _ in range(50):
        if proc.poll() is not None:
            raise RuntimeError(f"Core exited before readiness (status {proc.returncode})")
        if ready():
            return
        time.sleep(0.2)
    raise RuntimeError("Core readiness timeout")


def tcp_ready(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)


def markers(server_log, client_log):
    server = server_log.lower()
    client = client_log.lower()
    return {
        "server_received_handshake": "received handshake initiation" in server,
        "server_sent_handshake_response": "sending handshake response" in server,
        "client_received_handshake_response": "received handshake response" in client,
        "server_received_keepalive": "receiving keepalive packet" in server,
    }


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"awg-probe-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def isolated(root):
    # No physical interfaces, host firewall, or external network are accessible here.
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], text=True))
    if {x["ifname"] for x in links} != {"lo"}:
        raise RuntimeError("Refusing probe outside a fresh network namespace")
    check(["ip", "link", "set", "lo", "up"])
    target = "198.18.0.1"
    check(["ip", "address", "add", target + "/32", "dev", "lo"])
    m = installer()
    m.OPT, m.BIN = root / "core", root / "core/hiddify-core"
    keys = {"uuid": "00000000-0000-4000-8000-000000000001", "hy2": "unused", "path": "/unused",
            "server_private": m.wgkey(), "client_private": m.wgkey(), "psk": m.wgpsk()}
    for side in ("server", "client"):
        keys[side + "_public"] = m.wgpub(keys[side + "_private"])
    generated, profile = m.build_configs("probe.invalid", "127.0.0.1", None, keys, m.awg_options())
    server = {"log": {"level": "debug"}, "endpoints": generated["endpoints"],
              "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}
    port = m.free_port()
    client = m.local_config(profile, 2, port, "127.0.0.1")
    client["log"] = {"level": "debug"}
    for name, cfg in (("server", server), ("client", client)):
        m.write_json(root / (name + ".json"), cfg)
    env = {**os.environ, "LD_LIBRARY_PATH": str(m.OPT)}
    result = None
    failure = None
    with contextlib.ExitStack() as stack:
        target_server = stack.enter_context(http.server.HTTPServer((target, 0), Target))
        thread = threading.Thread(target=target_server.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join, 2)
        stack.callback(target_server.shutdown)
        for name in ("server", "client"):
            (root / (name + ".log")).touch()
        try:
            for name in ("server", "client"):
                work = root / name
                work.mkdir(mode=0o700)
                log = stack.enter_context(open(root / (name + ".log"), "ab"))
                proc = subprocess.Popen([str(m.BIN), "-D", str(work), "srun", "-c", str(root / (name + ".json"))],
                                        env=env, cwd=work, stdout=log, stderr=log)
                stack.callback(stop, proc)
                if name == "server":
                    wait_for(proc, lambda: bool(subprocess.check_output(
                        ["ss", "-H", "-lun", "sport = :51820"], text=True).strip()))
                else:
                    wait_for(proc, lambda: tcp_ready(port))
            result = subprocess.run(["curl", "-q", "--silent", "--show-error", "--fail", "--noproxy", "",
                                     "--socks5-hostname", f"127.0.0.1:{port}", "--connect-timeout", "8", "--max-time", "12",
                                     f"http://{target}:{target_server.server_port}/"], capture_output=True, timeout=17)
            time.sleep(1)
        except (RuntimeError, subprocess.SubprocessError, OSError) as e:
            failure = type(e).__name__ + (": " + str(e) if isinstance(e, RuntimeError) else "")
    observations = markers(*(root.joinpath(name + ".log").read_text(errors="replace") for name in ("server", "client")))
    for name, value in observations.items():
        print(f"{name}: {'YES' if value else 'NOT_OBSERVED'}")
    print("http_forwarding:", "PASS" if result is not None and result.returncode == 0 and result.stdout == b"awg-probe-ok" else "FAIL" if result is not None else "NOT_TESTED")
    if result is not None:
        print("curl_exit:", result.returncode)
    if failure:
        print("probe_error:", failure)
        return 1
    return 0


def main():
    os.umask(0o077)
    if os.geteuid() != 0:
        raise RuntimeError("Run as root to create an isolated network namespace")
    if len(sys.argv) == 3 and sys.argv[1] == "--isolated":
        return isolated(P(sys.argv[2]))
    if len(sys.argv) != 1:
        raise RuntimeError("Unexpected arguments")
    check(["unshare", "--net", "--", "true"])
    with tempfile.TemporaryDirectory(prefix="awg-probe-") as directory:
        root = P(directory)
        m = installer()
        m.OPT, m.BIN, m.STATE = root / "core", root / "core/hiddify-core", root / "state"
        m.STATE.mkdir(mode=0o700)
        m.download_core()
        return subprocess.run(["unshare", "--net", "--", sys.executable, str(SCRIPT), "--isolated", str(root)]).returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, subprocess.SubprocessError, OSError) as e:
        print("PROBE ERROR:", type(e).__name__, file=sys.stderr)
        sys.exit(1)
