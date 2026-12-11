#!/usr/bin/env python3
import argparse
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from device import Device, atomic, secure
from engine import Operation, TrialReverted
from verify import load_package

VERSION = '1.0.7'
TRIAL_SECONDS = 600
OPERATION_WAIT_SECONDS = TRIAL_SECONDS + 240
TERMINAL_PHASES = {'installed', 'uninstalled', 'reverted', 'failed'}
TRIAL_DECISION = 'trial-decision.json'
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')


def write_status(device, operation_id, phase, **values):
    data = dict(operation=operation_id, phase=phase, time=time.time(), **values)
    atomic(device.root / 'operation.json', (json.dumps(data) + '\n').encode('utf-8'), 0o600)
    return data


def cleanup_stage(stage, manifest):
    secure(stage)
    expected = set(manifest['files']) | {'release.json', 'release.sig'}
    if {path.name for path in stage.iterdir()} != expected:
        raise RuntimeError('Unexpected staging contents; retained for inspection')
    for path in stage.iterdir():
        secure(path)
        if not path.is_file():
            raise RuntimeError('Unexpected staging file type')
    for path in stage.iterdir():
        path.unlink()
    stage.rmdir()


def wait_for_trial(operation, operation_id, pid, state):
    device = operation.device
    identity = next(item for item in operation.lifecycle.processes(device, state) if item[0] == pid)
    decision = device.root / TRIAL_DECISION
    deadline = time.monotonic() + TRIAL_SECONDS
    write_status(device, operation_id, 'trial', expires=time.time() + TRIAL_SECONDS, boot=BOOT_ID.read_text().strip())
    try:
        while time.monotonic() < deadline:
            if identity not in operation.lifecycle.processes(device, state):
                print('The Move process stopped during the trial.', flush=True)
                return False
            if decision.exists() or decision.is_symlink():
                secure(decision)
                answer = json.loads(decision.read_text(encoding='utf-8'))
                if answer.get('operation') == operation_id:
                    return answer.get('keep') is True
            time.sleep(1)
        return False
    finally:
        if decision.exists() or decision.is_symlink():
            secure(decision)
            decision.unlink()


def decide_trial(device, keep):
    import fcntl
    lock_file = secure(device.root / 'install.lock')
    with lock_file.open('rb') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise RuntimeError('There is no running trial')
    status_file = secure(device.root / 'operation.json')
    status = json.loads(status_file.read_text(encoding='utf-8'))
    if (status.get('phase') != 'trial' or time.time() >= status.get('expires', 0)
            or status.get('boot') != BOOT_ID.read_text().strip()):
        raise RuntimeError('There is no trial awaiting a decision')
    decision = dict(operation=status['operation'], keep=keep)
    atomic(device.root / TRIAL_DECISION, json.dumps(decision).encode('utf-8'), 0o600)
    print('Trial decision recorded. The original installer session or --status will report the result.')
    return 0


def worker(args, package):
    import fcntl
    device = Device()
    device.prepare()
    if (package.parent != device.root or not package.name.startswith('.operation-')
            or args.lock_fd is None):
        raise RuntimeError('Unexpected installer worker context')
    actual = os.fstat(args.lock_fd)
    expected = (device.root / 'install.lock').stat()
    if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
        raise RuntimeError('Worker lock does not match this installation')
    fcntl.flock(args.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    manifest = load_package(package)
    operation_id = args.worker
    action = 'uninstall' if args.uninstall else 'install'
    phase = 'failed'
    try:
        write_status(device, operation_id, 'working', action=action)
        operation = Operation(package, device)
        operation.preflight(action, force_trial=args.trial)
        operation.apply(action, report=lambda message: print(message, flush=True),
                        confirm_trial=lambda pid, state: wait_for_trial(operation, operation_id, pid, state))
        phase = 'uninstalled' if args.uninstall else 'installed'
        write_status(device, operation_id, phase, action=action, version=manifest['version'])
    except TrialReverted as error:
        phase = 'reverted'
        print(str(error), flush=True)
        write_status(device, operation_id, phase, action=action)
    except Exception as error:
        print('Move Speech operation failed: ' + str(error), flush=True)
        write_status(device, operation_id, 'failed', action=action, error=str(error)[:2048])
    finally:
        try:
            cleanup_stage(package, manifest)
        except Exception as error:
            print('Installer staging retained: ' + str(error), flush=True)
        log = device.root / 'install.log'
        if log.exists() and log.stat().st_size > 131072:
            with log.open('rb') as stream:
                stream.seek(-65536, os.SEEK_END)
                tail = stream.read(65536)
            atomic(log, tail, 0o600)
        os.close(args.lock_fd)
    return 0 if phase != 'failed' else 1


def launch(args, package, operation):
    import fcntl
    device = operation.device
    lock_path = device.root / 'install.lock'
    if lock_path.exists() or lock_path.is_symlink():
        secure(lock_path)
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    stage = None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Preflight under the same lock that the detached worker inherits.
        operation.preflight('uninstall' if args.uninstall else 'install', force_trial=args.trial)
        manifest = operation.manifest
        stage = Path(tempfile.mkdtemp(prefix='.operation-', dir=device.root))
        for name in [*manifest['files'], 'release.json', 'release.sig']:
            source = package / name
            atomic(stage / name, source.read_bytes(), manifest['files'].get(name, {}).get('mode', 0o644))
        load_package(stage)
        previous_log = device.root / 'install.log'
        if previous_log.exists():
            secure(previous_log)
            previous_log.replace(device.root / 'install.previous.log')
        operation_id = uuid.uuid4().hex
        write_status(device, operation_id, 'starting', action='uninstall' if args.uninstall else 'install')
        command = [sys.executable, '-E', '-s', '-B', str(stage / 'install.py'), '--worker', operation_id,
                   '--lock-fd', str(descriptor)]
        if args.uninstall:
            command.append('--uninstall')
        if args.trial:
            command.append('--trial')
        with (device.root / 'install.log').open('wb', buffering=0) as log:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                       start_new_session=True, pass_fds=(descriptor,))
        print('The operation will continue safely if this SSH session disconnects.', flush=True)
        os.close(descriptor)
        descriptor = None
        deadline = time.monotonic() + OPERATION_WAIT_SECONDS
        last_phase = None
        can_answer = sys.stdin.isatty()
        while time.monotonic() < deadline:
            state = json.loads((device.root / 'operation.json').read_text())
            if state['operation'] == operation_id:
                if state['phase'] != last_phase:
                    print('Status: ' + state['phase'], flush=True)
                    last_phase = state['phase']
                    if last_phase == 'trial':
                        print('Speech trial ready. Test Sampling, held-step Velocity and the Wi-Fi character selector with dummy input.', flush=True)
                        if can_answer:
                            print('Type keep if all three speak, or revert to end the trial, and press Enter.', flush=True)
                        else:
                            print('In a second Move SSH session, run the same installer with --keep if all three speak, or --revert to end the trial.', flush=True)
                        print('Without confirmation, Move restores its previous startup after ten minutes.', flush=True)
                if last_phase == 'trial' and can_answer and select.select([sys.stdin], [], [], 0)[0]:
                    line = sys.stdin.readline()
                    answer = line.strip().casefold()
                    if answer in ('keep', 'revert'):
                        if time.time() < state['expires']:
                            decide_trial(device, answer == 'keep')
                        can_answer = False
                    elif line:
                        print('Type keep or revert, and press Enter.', flush=True)
                    else:
                        can_answer = False
                if state['phase'] in TERMINAL_PHASES:
                    # Status can be written just before final cleanup.
                    process.wait(timeout=20)
                    print((device.root / 'install.log').read_text(errors='replace')[-16384:], end='', flush=True)
                    return process.returncode
            if process.poll() is not None:
                raise RuntimeError('Installer worker stopped unexpectedly. Inspect install.log before retrying.')
            time.sleep(0.5)
        raise RuntimeError('Operation exceeded its wait limit. Check the installed status before retrying.')
    except BlockingIOError:
        raise RuntimeError('Another Move Speech operation is already running')
    finally:
        if descriptor is not None:
            os.close(descriptor)
            if stage is not None and stage.exists():
                cleanup_stage(stage, operation.manifest)


def main():
    parser = argparse.ArgumentParser(description='Install reversible Move accessibility fixes on the device.')
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--uninstall', action='store_true', help='restore unmodified native Move and its startup')
    actions.add_argument('--check', action='store_true', help='check compatibility without changing startup or restarting Move')
    actions.add_argument('--status', action='store_true', help='show the installed state and last operation')
    actions.add_argument('--trial', action='store_true', help='test local compatibility and startup verification even on known firmware')
    actions.add_argument('--keep', action='store_true', help='keep the speech fixes after a successful physical trial')
    actions.add_argument('--revert', action='store_true', help='end a speech trial and restore the previous startup')
    parser.add_argument('--yes', action='store_true', help='approve the brief restart without an interactive prompt')
    parser.add_argument('--version', action='version', version='Move Speech ' + VERSION)
    parser.add_argument('--worker', help=argparse.SUPPRESS)
    parser.add_argument('--lock-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    package = Path(__file__).resolve().parent
    if args.worker:
        return worker(args, package)
    device = Device()
    device.prepare()
    if args.keep or args.revert:
        return decide_trial(device, args.keep)
    if args.status:
        for name in ('state.json', 'operation.json'):
            path = device.root / name
            if path.exists():
                secure(path)
                print(name + ': ' + path.read_text()[:8192], flush=True)
        print('Speech startup: ' + ('enabled' if (device.root / 'enabled').is_file() else 'disabled'))
        return 0
    operation = Operation(package, device)
    plan = operation.preflight('uninstall' if args.uninstall else 'install', force_trial=args.trial)
    print('Firmware: ' + plan['profile']['version'] + '; layout: ' + plan['info']['layout'], flush=True)
    if plan.get('trial'):
        print('Local firmware compatibility passed. This firmware requires a ten-minute speech trial before keeping the fixes.', flush=True)
    elif not args.uninstall and not plan['profile']['hardware_verified']:
        print('This firmware profile passed offline tests but has not had a physical-device trial.', flush=True)
    if args.check:
        print('Compatibility and local patch build passed. No startup changes or restart performed.', flush=True)
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            raise RuntimeError('Non-interactive installation needs --yes; no restart was performed')
        answer = input('Move may restart briefly. Continue? [y/N] ').strip().casefold()
        if answer not in ('y', 'yes'):
            print('Cancelled. No startup changes or restart performed.')
            return 0
    return launch(args, package, operation)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        print('Move Speech: ' + str(error), file=sys.stderr, flush=True)
        raise SystemExit(1)
