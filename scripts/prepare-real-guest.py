#!/usr/bin/env python3
"""Operator-run setup of a NEW isolated Python OCI guest, never run by the code-writing machine.

Usage: python3 scripts/prepare-real-guest.py --config /PRIVATE/setup.json
Writes application code, demo-only scoped token, CA and initial target via vx.
Does not read API keys, install Virtax, edit cluster.toml, create forwards or wake hosts.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlparse


DEFAULT_ENV_ALLOWLIST = (
    'PATH',
    'VIRTAX_API',
    'VIRTAX_API_KEY',
    'HOME',
    'LANG',
    'LC_ALL',
    'TMPDIR',
    'SSL_CERT_FILE',
    'SSL_CERT_DIR',
)


def minimal_env(source=None, *, extra_allowlist=()):
    env_src = os.environ if source is None else source
    allowed = tuple(dict.fromkeys(DEFAULT_ENV_ALLOWLIST + tuple(extra_allowlist)))
    return {k: env_src[k] for k in allowed if k in env_src and isinstance(env_src[k], str)}


def main():
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('--config', required=True)
    a = p.parse_args(); os.umask(0o077)
    config_path = Path(a.config)
    if config_path.stat().st_mode & 0o077: raise ValueError('private config (0600) required')
    c = json.loads(config_path.read_text())
    vx = Path(c['vx']); machine = c['machine']
    if not vx.is_absolute() or not vx.is_file() or not machine.startswith('mch_'):
        raise ValueError('explicit vx and new platform machine ID required')
    u = urlparse(c['controller_url'])
    if u.scheme != 'https' or not u.port or not ipaddress.IPv4Address(u.hostname).is_global:
        raise ValueError('routable numeric IPv4 HTTPS callback required')
    token = Path(c['token_file'])
    if token.stat().st_mode & 0o077 or len(token.read_text().strip()) < 40:
        raise ValueError('private random scoped token required')
    log = Path(c['setup_log']); log.parent.mkdir(parents=True, exist_ok=True)
    sub_env = minimal_env()
    def run(args):
        argv = [str(vx), *args]
        intent = {'argv': argv, 'started_at': dt.datetime.now(dt.timezone.utc).isoformat()}
        with log.open('a') as f: f.write(json.dumps(dict(intent, kind='setup_intent')) + '\n'); f.flush(); os.fsync(f.fileno())
        try:
            r = subprocess.run(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, env=sub_env)
            result = dict(intent, kind='setup_result', returncode=r.returncode,
                          stdout_sha256=hashlib.sha256(r.stdout).hexdigest(),
                          stderr_sha256=hashlib.sha256(r.stderr).hexdigest(),
                          completed_at=dt.datetime.now(dt.timezone.utc).isoformat())
            with log.open('a') as f: f.write(json.dumps(result) + '\n'); f.flush(); os.fsync(f.fileno())
            if r.returncode: raise RuntimeError('setup unknown outcome; inspect log; no automatic retry')
        except subprocess.TimeoutExpired:
            with log.open('a') as f: f.write(json.dumps(dict(intent, kind='setup_timeout_unknown_effect')) + '\n')
            raise
    run(['machine', 'exec', machine, '--no-terminal', '--', 'python3', '-c',
         "from pathlib import Path; assert not Path('/srv/contract/current.txt').exists(); assert not Path('/run/contract-demo/config.json').exists()"])
    run(['machine', 'exec', machine, '--no-terminal', '--', 'mkdir', '-p',
         '/app/contractdemo', '/srv/contract', '/run/contract-demo'])
    source = Path(__file__).resolve().parents[1] / 'contractdemo'
    for name in ('__init__.py', 'core.py', 'real_protocol.py', 'real_guest.py'):
        run(['machine', 'fs', 'write', machine, '/app/contractdemo/' + name,
             '--input', str(source / name), '--mode', '644'])
    run(['machine', 'fs', 'write', machine, '/run/contract-demo/token', '--input', str(token), '--mode', '600'])
    run(['machine', 'fs', 'write', machine, '/run/contract-demo/controller-ca.pem',
         '--input', c['controller_ca'], '--mode', '644'])
    # Private temporary config files stay outside the repository and are removed locally.
    with tempfile.TemporaryDirectory(prefix='guest-setup-', dir=token.parent) as temp:
        root = Path(temp)
        config = root / 'config.json'
        config.write_text(json.dumps(dict(file='/srv/contract/current.txt', target=c['target'],
              token_file='/run/contract-demo/token', controller_url=c['controller_url'],
              controller_ca='/run/contract-demo/controller-ca.pem', port=8080)))
        config.chmod(0o600)
        initial = root / 'before.txt'; initial.write_text(c['before_content']); initial.chmod(0o600)
        run(['machine', 'fs', 'write', machine, '/run/contract-demo/config.json',
             '--input', str(config), '--mode', '600'])
        run(['machine', 'fs', 'write', machine, '/srv/contract/current.txt',
             '--input', str(initial), '--mode', '600'])
    run(['machine', 'exec', machine, '--no-terminal', '--cwd', '/app', '--',
         'python3', '-m', 'contractdemo.real_guest', 'launch', '--config', '/run/contract-demo/config.json'])
    print(json.dumps({'setup_commands_completed': True, 'readiness': 'RUNNER_PREFLIGHT_REQUIRED',
                      'before_sha256': hashlib.sha256(c['before_content'].encode()).hexdigest()}))


if __name__ == '__main__':
    main()
