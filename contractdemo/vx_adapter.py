"""Narrow vx subprocess boundary. No workflow attestation or automatic retry.

FAKE_VX_ONLY is the default provenance; even real command results stay UNVERIFIED
until independent platform evidence is collected.
"""
import copy
import json
import math
import os
from pathlib import Path
import re
import subprocess
import uuid

from .core import canonical, digest, now, require

UPSTREAM = 'ead3836fb93e17db9a0b2ba5b8d986d5e0d5b7b4'

# Explicit minimal environment allowlist for vx subprocesses.
# Never pass full os.environ.copy() in multi-role runs.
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


def minimal_env(source=None, *, extra_allowlist=(), required=()):
    """Construct a minimal allowlisted environment dict for subprocess calls.

    Drops all role credentials, canary variables, and unrelated host variables.
    """
    env_src = os.environ if source is None else source
    allowed = tuple(dict.fromkeys(DEFAULT_ENV_ALLOWLIST + tuple(extra_allowlist)))
    out = {k: env_src[k] for k in allowed if k in env_src and isinstance(env_src[k], str)}
    for key in required:
        require(key in out and bool(out[key]), 'missing required env var: ' + key)
    return out


def resource(value, prefix):
    require(isinstance(value, str) and re.fullmatch(prefix + r'_[A-Za-z0-9]+', value),
            'invalid resource ID: ' + prefix)
    return value


def word(value):
    require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', value),
            'invalid name')
    return value


def sha(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value), 'invalid SHA256')
    return value


class VxFailure(RuntimeError):
    """May have taken effect. Never retry a mutation from this exception alone."""
    def __init__(self, kind, event_id):
        super().__init__('vx ' + kind + '; reconcile before retry; event=' + event_id)
        self.kind, self.event_id = kind, event_id


class VxAdapter:
    def __init__(self, executable, ledger, *, timeout=15, provenance='FAKE_VX_ONLY', env=None):
        executable = Path(executable)
        require(executable.is_absolute() and executable.is_file(), 'absolute vx executable required')
        require(os.access(executable, os.X_OK), 'vx not executable')
        require(isinstance(timeout, (int, float)) and math.isfinite(timeout) and timeout > 0,
                'finite positive timeout required')
        require(provenance in {'FAKE_VX_ONLY', 'UNVERIFIED_REAL_VX'}, 'provenance required')
        self.executable, self.ledger = str(executable), ledger
        self.timeout, self.provenance = timeout, provenance
        # No shell, login, key, API or environment management. Caller owns credentials.
        self.env = None if env is None else dict(env)

    def _record(self, pid, event, binding=None):
        with self.ledger.locked() as rows:
            record = self.ledger.current(rows, pid)
            current = {k: record[k] for k in ('proposal_sha256', 'target',
                       'expected_before_sha256', 'desired_after_sha256', 'source_machine_id')}
            require(binding is None or binding == current, 'proposal binding changed')
            event = copy.deepcopy(event)
            event.update(binding=current, provenance=self.provenance, virtax_executed=False,
                         platform_verified=False, upstream_commit=UPSTREAM)
            record.setdefault('vx_events', []).append(event)
            self.ledger._append(rows, record)
            return event

    def observe_hash(self, pid, phase, actual_sha256):
        """Caller-supplied observation, not a platform/file read or verification."""
        require(phase in {'before', 'after', 'rollback'}, 'observation phase')
        sha(actual_sha256)
        record = self.ledger.get(pid)
        if phase == 'before':
            require(actual_sha256 == record['expected_before_sha256'], 'before hash mismatch')
        return self._record(pid, dict(event_id=str(uuid.uuid4()), kind='hash_observation',
                            phase=phase, actual_sha256=actual_sha256,
                            origin='CALLER_SUPPLIED_UNVERIFIED', at=now()))

    def _call(self, pid, args, parse, *, input_bytes=None, json_flag=True):
        argv = [self.executable, *args] + (['--json'] if json_flag else [])
        event_id = str(uuid.uuid4())
        intent = self._record(pid, dict(event_id=event_id, kind='command_intent',
                              argv=argv, timeout=self.timeout,
                              stdin_sha256=None if input_bytes is None else digest(input_bytes), at=now()))
        outcome = dict(event_id=event_id, kind='command_result', argv=argv, at=now())
        parsed = None
        try:
            io = {'stdin': subprocess.DEVNULL} if input_bytes is None else {'input': input_bytes}
            result = subprocess.run(argv, shell=False, capture_output=True,
                                    timeout=self.timeout, env=self.env, check=False, **io)
            outcome.update(returncode=result.returncode, stdout_sha256=digest(result.stdout),
                           stderr_sha256=digest(result.stderr))
            if result.returncode:
                outcome['status'] = 'nonzero_unknown_effect'
            else:
                try:
                    obj = json.loads(result.stdout)
                    require(isinstance(obj, dict), 'JSON object required')
                    parsed = parse(obj)
                    outcome.update(status='parsed_unverified', parsed=parsed)
                except (ValueError, KeyError, TypeError, AttributeError, IndexError) as error:
                    outcome.update(status='parse_or_contract_failure_unknown_effect',
                                   error_type=type(error).__name__)
        except subprocess.TimeoutExpired as error:
            outcome.update(status='timeout_unknown_effect',
                           stdout_sha256=digest(error.stdout or b''),
                           stderr_sha256=digest(error.stderr or b''))
        except OSError as error:
            outcome.update(status='execution_error_unknown_effect', error_type=type(error).__name__)
        # If this append fails, durable intent remains. Do not retry the command.
        outcome['completed_at'] = now()
        self._record(pid, outcome, intent['binding'])
        if outcome['status'] != 'parsed_unverified':
            raise VxFailure(outcome['status'], event_id)
        return dict(value=parsed, event_id=event_id, provenance=self.provenance,
                    virtax_executed=False, platform_verified=False)

    def capture(self, pid):
        machine = resource(self.ledger.get(pid)['source_machine_id'], 'mch')
        return self._call(pid, ['machine', 'capture', machine],
                          lambda obj: resource(obj['id'], 'pnt'))

    @staticmethod
    def _point(obj, expected):
        require(obj.get('id') == expected, 'point ID mismatch')
        require(obj.get('ready') is True and not obj.get('failed') and not obj.get('doubtful'),
                'point not usable')
        resource(obj['of'], 'mch')
        disks = obj['disks']
        require(isinstance(disks, list) and disks, 'point disks required')
        names = set()
        for disk in disks:
            name = word(disk['name'])
            require(name not in names, 'duplicate disk name')
            names.add(name)
            resource(disk['disk'], 'dsk')
        require('boot' in names, 'boot disk required')
        return dict(id=expected, of=obj['of'], disks=disks, ready=True)

    def point(self, pid, point, *, wait=False):
        resource(point, 'pnt')
        expected_source = self.ledger.get(pid)['source_machine_id']
        def parse(obj):
            value = self._point(obj, point)
            require(value['of'] == expected_source, 'point source mismatch')
            return value
        return self._call(pid, ['point', 'wait' if wait else 'get', point], parse)

    def copy_disk(self, pid, disk):
        resource(disk, 'dsk')
        return self._call(pid, ['disk', 'copy', disk], lambda obj: resource(obj['id'], 'dsk'))

    def wait_disk(self, pid, disk):
        resource(disk, 'dsk')
        def parse(obj):
            require(obj.get('id') == disk and obj.get('ready') is True and not obj.get('failed') and not obj.get('doubtful'), 'disk not ready')
            return dict(id=disk, ready=True)
        return self._call(pid, ['disk', 'wait', disk], parse)

    @staticmethod
    def replacement_args(point, copies, networks, mounts=None):
        """Explicit mappings only; caller validates copies against point manifest.

        Each point net must be supplied, and each point disk copied. No routes are
        assigned here. Multiple disks use explicit original names/mount paths.
        """
        resource(point, 'pnt')
        require(isinstance(copies, dict) and 'boot' in copies, 'boot copy required')
        require(isinstance(networks, dict) and bool(networks), 'explicit networks required')
        mounts = {} if mounts is None else mounts
        require(set(mounts) <= (set(copies) - {'boot'}), 'unknown block mount')
        for name, disk in copies.items():
            word(name)
            resource(disk, 'dsk')
        require(len(set(copies.values())) == len(copies), 'duplicate copied disk')
        args = ['machine', 'create', copies['boot'], '--point', point]
        for name in sorted(set(copies) - {'boot'}):
            mount = mounts.get(name)
            if mount is not None:
                require(isinstance(mount, str) and mount.startswith('/') and
                        ':' not in mount and not any(c.isspace() for c in mount), 'invalid mount path')
            args += ['--block', name + '=' + copies[name] + (':' + mount if mount else '')]
        for name, network in sorted(networks.items()):
            word(name)
            resource(network, 'net')
            args += ['--net', name + '=' + network, '--egress', name + '=none']
        return args + ['--wait']

    def create_replacement(self, pid, point, copies, networks, mounts=None):
        return self._call(pid, self.replacement_args(point, copies, networks, mounts),
                          lambda obj: resource(obj['id'], 'mch'))

    def route_target(self, pid, kind, route):
        require(kind in {'port', 'host'}, 'route kind')
        resource(route, 'prt' if kind == 'port' else 'hst')
        def parse(obj):
            require(obj.get('id') == route, 'route ID mismatch')
            target = obj.get('to')
            if target is not None:
                require(isinstance(target, dict), 'route target shape')
                resource(target['machine'], 'mch')
                require(type(target['port']) is int and 1 <= target['port'] <= 65535, 'route port')
                if kind == 'port':
                    word(target['net'])
            return dict(id=route, to=target)
        return self._call(pid, [kind, 'get', route], parse)

    def rollback_proposal(self, pid, point_manifest):
        """Plan only. No fictional `vx rollback`, cutover, or completion attestation."""
        source = self.ledger.get(pid)['source_machine_id']
        point = self._point(point_manifest, resource(point_manifest['id'], 'pnt'))
        require(point['of'] == source, 'point source mismatch')
        return self._record(pid, dict(event_id=str(uuid.uuid4()), kind='rollback_proposal',
                            at=now(), point=point,
                            copy_commands=[['disk', 'copy', d['disk'], '--json'] for d in point['disks']],
                            remaining=['wait all copies', 'create from point with all named disks/nets',
                                       'direct readback', 'fence old instance', 'route each port/host',
                                       'route get and public fresh readback', 'reconcile then restore writes'],
                            status='PLAN_ONLY_UNVERIFIED'))
