#!/usr/bin/env python3
"""Operator-run setup script for 3-machine 3-network multiseat deployment via vx.

Uploads ONLY the minimal role service modules, controller CA cert, per-role config,
and that single machine's own scoped bearer token. Never uploads controller TLS key,
registry file, ledger file, or other roles' tokens. Uses an explicit minimal env allowlist.

Usage: python3 scripts/prepare-multiseat.py --config /PRIVATE/multiseat-deploy.json
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlparse

ROLE_ORDER = ('proposer', 'approver', 'target')
SHARED_MODULES = (
    '__init__.py',
    'core.py',
    'real_protocol.py',
    'multiseat_states.py',
    'multiseat_cj.py',
    'multiseat_auth.py',
    'multiseat_role_service.py',
)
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


def _check_private_file(path):
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValueError(f'regular non-symlink file required: {p}')
    if p.stat().st_mode & 0o077 != 0:
        raise ValueError(f'private mode (0600) required: {p}')
    return p


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    cfg = json.loads(_check_private_file(args.config).read_text(encoding='utf-8'))

    vx = Path(cfg['vx'])
    if not vx.is_absolute() or not vx.is_file():
        raise ValueError('explicit absolute vx path required')
    controller_url = cfg['controller_url']
    u = urlparse(controller_url)
    if u.scheme != 'https' or not u.port:
        raise ValueError('HTTPS controller_url with explicit port required')
    controller_ca = Path(cfg['controller_ca'])
    if not controller_ca.is_file():
        raise ValueError('controller_ca file required')

    roles_cfg = cfg['roles']
    if set(roles_cfg.keys()) != set(ROLE_ORDER):
        raise ValueError('roles must contain exactly proposer, approver, target')

    log_path = Path(cfg['setup_log'])
    log_path.parent.mkdir(parents=True, exist_ok=True)
    sub_env = minimal_env()
    src_dir = Path(__file__).resolve().parents[1] / 'contractdemo'

    def run(role_name, vx_args):
        argv = [str(vx), *vx_args]
        intent = {
            'role': role_name,
            'argv': argv,
            'started_at': dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        with log_path.open('a', encoding='utf-8') as f:
            f.write(json.dumps(dict(intent, kind='setup_intent')) + '\n')
            f.flush()
            os.fsync(f.fileno())
        try:
            res = subprocess.run(
                argv, shell=False, stdin=subprocess.DEVNULL,
                capture_output=True, timeout=30, env=sub_env,
            )
            record = dict(
                intent,
                kind='setup_result',
                returncode=res.returncode,
                stdout_sha256=hashlib.sha256(res.stdout).hexdigest(),
                stderr_sha256=hashlib.sha256(res.stderr).hexdigest(),
                completed_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            )
            with log_path.open('a', encoding='utf-8') as f:
                f.write(json.dumps(record) + '\n')
                f.flush()
                os.fsync(f.fileno())
            if res.returncode != 0:
                raise RuntimeError(f'setup failed for {role_name}; inspect log; no automatic retry')
        except subprocess.TimeoutExpired:
            with log_path.open('a', encoding='utf-8') as f:
                f.write(json.dumps(dict(intent, kind='setup_timeout_unknown_effect')) + '\n')
                f.flush()
                os.fsync(f.fileno())
            raise

    deployed = {}
    for role in ROLE_ORDER:
        rc = roles_cfg[role]
        machine = rc['machine']
        if not isinstance(machine, str) or not machine.startswith('mch_'):
            raise ValueError(f'invalid machine ID for {role}')
        token_file = _check_private_file(rc['token_file'])
        if len(token_file.read_text(encoding='utf-8').strip()) < 40:
            raise ValueError(f'weak scoped token for {role}')
        port = int(rc.get('port', 8080))
        dirs = ['/app/contractdemo', '/run/multiseat']
        if role == 'target':
            dirs.append('/srv/contract')
        run(role, ['machine', 'exec', machine, '--no-terminal', '--', 'mkdir', '-p', *dirs])
        for mod in SHARED_MODULES:
            run(role, ['machine', 'fs', 'write', machine, '/app/contractdemo/' + mod,
                       '--input', str(src_dir / mod), '--mode', '644'])
        # Upload ONLY this machine's own role token and controller CA.
        run(role, ['machine', 'fs', 'write', machine, '/run/multiseat/token',
                   '--input', str(token_file), '--mode', '600'])
        run(role, ['machine', 'fs', 'write', machine, '/run/multiseat/controller-ca.pem',
                   '--input', str(controller_ca), '--mode', '644'])

        with tempfile.TemporaryDirectory(prefix=f'ms-setup-{role}-', dir=token_file.parent) as tmp:
            role_cfg = {
                'role': role,
                'token_file': '/run/multiseat/token',
                'controller_url': controller_url,
                'controller_ca': '/run/multiseat/controller-ca.pem',
                'port': port,
                'bind': rc.get('bind', '0.0.0.0' if role == 'target' else '127.0.0.1'),
            }
            if role == 'target':
                role_cfg['file'] = '/srv/contract/current.txt'
                role_cfg['logical_target_id'] = rc['logical_target_id']
                before_path = Path(tmp) / 'before.txt'
                before_path.write_text(rc['before_content'], encoding='utf-8')
                before_path.chmod(0o600)
                run(role, ['machine', 'fs', 'write', machine, '/srv/contract/current.txt',
                           '--input', str(before_path), '--mode', '600'])
            cfg_path = Path(tmp) / 'config.json'
            cfg_path.write_text(json.dumps(role_cfg, sort_keys=True), encoding='utf-8')
            cfg_path.chmod(0o600)
            run(role, ['machine', 'fs', 'write', machine, '/run/multiseat/config.json',
                       '--input', str(cfg_path), '--mode', '600'])

        run(role, ['machine', 'exec', machine, '--no-terminal', '--cwd', '/app', '--',
                   'python3', '-m', 'contractdemo.multiseat_role_service', 'launch',
                   '--config', '/run/multiseat/config.json'])
        deployed[role] = {'machine': machine, 'port': port}

    print(json.dumps({'setup_commands_completed': True, 'deployed': deployed}, sort_keys=True))


if __name__ == '__main__':
    main()
