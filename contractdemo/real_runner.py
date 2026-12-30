"""Operator-run isolated real runner. No install, wake, keys, or cluster edits.

Usage: python3 -m contractdemo.real_runner --config PRIVATE_CONFIG.json
Every real execution requires the operator's environment and review. Tests use FAKE_VX_ONLY.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import threading
from urllib.parse import urlparse
from urllib.request import Request, build_opener

from .core import canonical, digest, now, require
from .vx_adapter import VxAdapter, resource, word
from .real_workflow import RealWorkflow, controller_handler
from .real_protocol import read_token, tls_server, LIMIT, NoRedirect
from .real_guest import MARKER


def stable_device_topology(devices):
    """Extract stable device topology ignoring frozen point disk IDs.

    Allows point snapshot disk IDs to differ from live source disk IDs while
    strictly rejecting any change in device kind, name, network, or mountAt,
    missing/extra disks, duplicate names, or unknown device kinds.
    """
    require(isinstance(devices, list) and bool(devices), 'device list required')
    topology = []
    seen = set()
    for d in devices:
        require(isinstance(d, dict), 'device entry must be object')
        kind = d.get('kind')
        name = d.get('name')
        require(kind in {'block', 'net'}, 'unknown device kind')
        require(isinstance(name, str) and bool(name), 'device name required')
        require((kind, name) not in seen, 'duplicate device')
        seen.add((kind, name))
        if kind == 'block':
            topology.append(('block', name, d.get('mountAt')))
        else:
            network = d.get('network')
            require(isinstance(network, str) and bool(network), 'network ID required')
            topology.append(('net', name, network))
    return sorted(topology)


class RealVx(VxAdapter):
    def machine(self, pid, machine):
        resource(machine, 'mch')
        def parse(obj):
            require(obj.get('id') == machine, 'machine ID')
            require(isinstance(obj.get('shape'), dict), 'machine shape')
            require(obj.get('phase') in {'running', 'stopped'}, 'machine phase not settled')
            return obj
        return self._call(pid, ['machine', 'get', machine], parse)['value']

    def guest(self, pid, machine, path, body=None):
        resource(machine, 'mch')
        require(path in {'/status', '/preflight', '/freeze', '/apply', '/restore'}, 'guest path')
        args = ['machine', 'exec', machine, '--input', '--no-terminal', '--cwd', '/app', '--',
                'python3', '-m', 'contractdemo.real_guest', 'request',
                '--config', '/run/contract-demo/config.json']
        return self._call(pid, args, lambda obj: obj,
                          input_bytes=canonical(dict(path=path, body=body)), json_flag=False)['value']

    def manifest(self, pid, point, source):
        def parse(obj):
            value = self._point(obj, point)
            require(value['of'] == source and isinstance(obj.get('shape'), dict), 'point shape/source')
            devices = obj['shape'].get('devices')
            require(isinstance(devices, list), 'point device list')
            blocks = [d['name'] for d in devices if d.get('kind') == 'block']
            nets = [d['name'] for d in devices if d.get('kind') == 'net']
            require(len(blocks) + len(nets) == len(devices), 'unknown device kind')
            require(len(set(blocks)) == len(blocks) and set(blocks) == {d['name'] for d in value['disks']},
                    'point blocks/disks mismatch')
            require(nets == ['eth0'], 'minimal runner requires exactly eth0')
            return dict(value, shape=obj['shape'])
        return self._call(pid, ['point', 'wait', resource(point, 'pnt')], parse)['value']

    def exclusive_route(self, pid, machine, route):
        ports = self._call(pid, ['port', 'list', '--machine', machine],
                           lambda obj: obj['ports'])['value']
        hosts = self._call(pid, ['host', 'list', '--machine', machine],
                           lambda obj: obj['hosts'])['value']
        require(isinstance(ports, list) and [p['id'] for p in ports] == [route],
                'minimal runner requires exactly its one public port')
        require(hosts == [], 'minimal runner requires no hosts pointing at source')

    def replacement(self, pid, manifest, copies, controller_url):
        devices = manifest['shape']['devices']
        require(isinstance(devices, list), 'point devices')
        blocks = {d['name']: d for d in devices if d['kind'] == 'block'}
        nets = {d['name']: d for d in devices if d['kind'] == 'net'}
        require(len(blocks) + len(nets) == len(devices), 'unknown/duplicate device')
        require(set(copies) == set(blocks) == {d['name'] for d in manifest['disks']},
                'all point disks must be copied')
        require(nets and set(nets) == {'eth0'}, 'minimal runner supports one eth0 net')
        mounts = {n: d['mountAt'] for n, d in blocks.items() if n != 'boot' and d.get('mountAt')}
        args = self.replacement_args(manifest['id'], copies,
                                     {n: d['network'] for n, d in nets.items()}, mounts)
        endpoint = urlparse(controller_url)
        ipaddress.IPv4Address(endpoint.hostname)
        require(endpoint.scheme == 'https' and endpoint.port, 'numeric IPv4 HTTPS callback required')
        # Creation-time isolation allows ONLY the controller's numeric IPv4 TCP endpoint.
        for name in nets:
            index = args.index(name + '=none')
            args[index] = name + '=allow ' + endpoint.hostname + '/32 tcp ' + str(endpoint.port)
            args[index + 1:index + 1] = ['--egress', name + '=deny 0.0.0.0/0']
        return self._call(pid, args, lambda obj: resource(obj['id'], 'mch'))['value']

    def fence(self, pid, machine):
        self._call(pid, ['machine', 'stop', resource(machine, 'mch'), '--wait'],
                   lambda obj: obj)
        actual = self.machine(pid, machine)
        require(actual['phase'] == 'stopped', 'old machine not stopped')
        return actual

    def route(self, pid, route, machine, port):
        resource(route, 'prt'); resource(machine, 'mch')
        require(type(port) is int and 1 <= port <= 65535, 'port range')
        self._call(pid, ['port', 'route', route, '--to', machine + ':eth0:' + str(port)],
                   lambda obj: obj)
        target = self.route_target(pid, 'port', route)['value']['to']
        require(target == dict(machine=machine, net='eth0', port=port), 'route readback mismatch')
        return target


class Runner:
    def __init__(self, config, workflow=None, adapter=None):
        self.c = config
        self.w = workflow or RealWorkflow(config['ledger'])
        self.vx = adapter or RealVx(config['vx'], self.w.ledger,
                         timeout=config.get('command_timeout', 30), provenance='UNVERIFIED_REAL_VX')
        self.pid = config['proposal_id']

    def record(self, kind, **values):
        return self.vx._record(self.pid, dict(event_id=secrets.token_hex(16), kind=kind,
                                             at=now(), **values))

    def snapshot(self, machine, expected, *, frozen=None):
        actual = self.vx.guest(self.pid, machine, '/status')
        require(actual.get('guest_mode') == 'REAL_RUNNER', 'wrong guest service')
        require(actual['target'] == self.c['target'], 'snapshot target')
        require(digest(actual['content'].encode()) == actual['sha256'] == expected, 'snapshot hash')
        if frozen is not None:
            require(actual['frozen'] is frozen, 'guest freeze state')
        return actual

    def public_read(self, expected, machine):
        url = self.c['public_url'].rstrip('/') + '/status'
        parsed = urlparse(url)
        require(parsed.scheme in {'http', 'https'} and not parsed.username and not parsed.password
                and not parsed.query and not parsed.fragment,
                'public read URL')
        intent = self.record('public_read_intent', url=url, expected_machine=machine,
                             probe_nonce=secrets.token_hex(16))
        try:
            req = Request(url, headers={'Connection': 'close', 'Cache-Control': 'no-cache',
                                       'X-Probe-Nonce': intent['probe_nonce']})
            with build_opener(NoRedirect()).open(req, timeout=8) as response:
                raw = response.read(LIMIT + 1)
                require(len(raw) <= LIMIT, 'public response size')
                actual = json.loads(raw)
            require(actual['target'] == self.c['target'], 'public target')
            require(digest(actual['content'].encode()) == actual['sha256'] == expected, 'public hash')
            self.record('public_read_result', intent_id=intent['event_id'], url=url,
                        response_sha256=digest(raw), target_sha256=actual['sha256'],
                        expected_machine=machine, result='MATCHED_FRESH_CONNECTION')
            return actual
        except BaseException:
            self.record('public_read_failure', intent_id=intent['event_id'], result='UNDETERMINED')
            raise

    def _execute(self):
        c, w, vx, pid = self.c, self.w, self.vx, self.pid
        source = resource(c['machine'], 'mch')
        resource(c['route'], 'prt')
        injection = c.get('injection', 'none')
        w.propose(pid, c['target'], c['content'], c['before_sha256'], source, injection)
        w.approve(pid, c['approval_nonce'], c['approval_expiry'], c['approver'],
                  auto_rollback=injection != 'none')
        version = vx._call(pid, ['version'], lambda obj: obj)['value']
        cluster = vx._call(pid, ['cluster', 'version'], lambda obj: obj)['value']
        baseline = 'metadata-sha256:' + digest(canonical(dict(vx=version, cluster=cluster)))
        source_info = vx.machine(pid, source)
        require(source_info['phase'] == 'running', 'source not running')
        require(source_info['shape']['kind'] == 'oci', 'Python guest requires OCI')
        vx.exclusive_route(pid, source, c['route'])
        old_to = vx.route_target(pid, 'port', c['route'])['value']['to']
        require(old_to == dict(machine=source, net='eth0', port=8080), 'source route mismatch')
        health = vx.guest(pid, source, '/preflight', {})
        require(health == {'ok': True, 'controller': 'OUTSIDE_GUEST'}, 'guest callback unreachable')
        self.snapshot(source, c['before_sha256'])
        frozen = vx.guest(pid, source, '/freeze', {})
        require(frozen['target'] == c['target'], 'freeze target')
        w.freeze(pid, frozen['sha256'], frozen['frozen'])
        point = vx.capture(pid)['value']
        manifest = vx.manifest(pid, point, source)
        require(stable_device_topology(manifest['shape']['devices']) ==
                stable_device_topology(source_info['shape']['devices']),
                'source devices changed before capture; reconcile manifest')
        w.point(pid, point, True, [d['disk'] for d in manifest['disks']],
                source_info['shape']['devices'], baseline)
        self.record('point_manifest', manifest=manifest, route_before=old_to)
        known, capability = w.authorize(pid)
        applied = vx.guest(pid, source, '/apply', dict(pid=pid, grant=capability,
                           target=c['target'], content=c['content'], before=c['before_sha256'],
                           injection=injection))
        require(applied['injection'] == injection and applied.get('claim_receipt'), 'apply receipt')
        w.applied(pid, applied['sha256'])
        actual = vx.guest(pid, source, '/status')
        require(actual['target'] == c['target'] and actual['sha256'] == digest(actual['content'].encode()),
                'direct verification shape/hash')
        intended = digest(c['content'].encode())
        deterministic = (injection == 'append-marker-v1' and
                         actual['content'] == c['content'] + MARKER and
                         applied['sha256'] == actual['sha256'])
        self.record('validation_readback', actual_sha256=actual['sha256'], desired_sha256=intended,
                    failure_injection=injection, injection_observed=deterministic)
        verified = w.validate(pid, actual['sha256'], actual['content'] == c['content'],
                              'deterministic' if deterministic else 'undetermined')
        require(verified['state'] in {'verified', 'rollback_started'}, 'validation requires review')
        active, expected, old_stopped = source, intended, False
        if verified['state'] == 'rollback_started':
            copies = {}
            for disk in manifest['disks']:
                copy = vx.copy_disk(pid, disk['disk'])['value']
                require(copy not in [d['disk'] for d in manifest['disks']], 'copy reused point disk')
                vx.wait_disk(pid, copy)
                copies[disk['name']] = copy
            require(len(set(copies.values())) == len(copies), 'duplicate copied disk')
            replacement = vx.replacement(pid, manifest, copies, c['controller_url'])
            require(replacement != source, 'replacement must be a new platform machine')
            require(vx.machine(pid, replacement)['phase'] == 'running', 'replacement not running')
            self.snapshot(replacement, c['before_sha256'], frozen=True)
            require(vx.guest(pid, replacement, '/preflight', {}) == health,
                    'replacement callback unavailable')
            vx.fence(pid, source)
            new_to = vx.route(pid, c['route'], replacement, 8080)
            self.public_read(c['before_sha256'], replacement)
            # Recheck source phase after cutover and before any thaw.
            require(vx.machine(pid, source)['phase'] == 'stopped', 'old machine no longer stopped')
            w.rollback(pid, point, replacement, c['before_sha256'], True, True, list(copies.values()))
            self.record('rollback_evidence', point=point, source=source, replacement=replacement,
                        disk_copies=copies, route_after=new_to, old_phase='stopped')
            active, expected, old_stopped = replacement, c['before_sha256'], True
        else:
            # Success also requires a fresh public read through the configured source route.
            require(vx.route_target(pid, 'port', c['route'])['value']['to'] == old_to, 'route moved')
            self.public_read(expected, active)
        self.snapshot(active, expected, frozen=True)
        persisted = w.ledger.get(pid)
        require(persisted['approval_consumed_at'] and persisted.get('grant_used') is True,
                'external consumption/claim missing')
        w.prepare_restore(pid, old_stopped=old_stopped, dry_run=True, ledger_ok=True)
        restored = vx.guest(pid, active, '/restore', {'pid': pid})
        require(restored['frozen'] is False and restored['sha256'] == expected, 'thaw ack mismatch')
        final = w.restore(pid, old_stopped=old_stopped, dry_run=True, ledger_ok=True)
        self.record('runner_completed', state=final['state'], outcome=final['outcome'],
                    active_machine=active, final_sha256=expected)
        return dict(proposal_id=pid, state=final['state'], outcome=final['outcome'],
                    active_machine=active, provenance=vx.provenance,
                    virtax_executed=False, platform_review='OPERATOR_REVIEW_REQUIRED',
                    note='command/HTTP receipts collected; platform claims require operator review')

    def execute(self):
        try:
            return self._execute()
        except BaseException as error:
            try:
                known = self.w.ledger.get(self.pid)
                if known['state'] != 'writes_restored':
                    self.w.uncertain(self.pid, 'runner interrupted: ' + type(error).__name__)
            except Exception:
                pass  # Durable intents are the fallback if the ledger itself cannot append.
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    config_path = Path(args.config)
    require(config_path.stat().st_mode & 0o077 == 0, 'private config (0600) required')
    c = json.loads(config_path.read_text())
    endpoint = urlparse(c['controller_url'])
    require(endpoint.scheme == 'https' and endpoint.port and endpoint.hostname,
            'HTTPS callback with explicit port required')
    require(ipaddress.IPv4Address(endpoint.hostname).is_global, 'use routable numeric callback IPv4')
    workflow = RealWorkflow(c['ledger'])
    workflow.recover()
    # Prevent an uncertain previous proposal from being silently retried by relaunch.
    with workflow.ledger.locked() as rows:
        require(not any(r['proposal_id'] == c['proposal_id'] for r in rows), 'new proposal ID required')
    token = read_token(c['token_file'])
    with tls_server(controller_handler(workflow), c.get('bind', '0.0.0.0'),
                    c.get('controller_port', 8443), token, c['tls_cert'], c['tls_key']) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            print(json.dumps(Runner(c, workflow).execute(), sort_keys=True))
        finally:
            server.shutdown(); thread.join(timeout=10)


if __name__ == '__main__':
    main()
