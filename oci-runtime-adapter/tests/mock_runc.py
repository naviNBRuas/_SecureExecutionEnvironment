#!/usr/bin/env python3
import sys
import json
import os
import argparse

STATE_DIR = os.path.join(os.getcwd(), "mock_runc_state")

def get_state_file(container_id):
    return os.path.join(STATE_DIR, f"{container_id}.json")

def save_state(container_id, data):
    with open(get_state_file(container_id), 'w') as f:
        json.dump(data, f)

def load_state(container_id):
    path = get_state_file(container_id)
    if not os.path.exists(path):
        return None
    with open(path, 'r') as f:
        return json.load(f)

def main():
    if not os.path.exists(STATE_DIR):
        os.makedirs(STATE_DIR)

    parser = argparse.ArgumentParser()
    parser.add_argument('--root', help='root directory')
    subparsers = parser.add_subparsers(dest='command')

    # Version
    parser.add_argument('--version', action='store_true')

    # Create
    create_parser = subparsers.add_parser('create')
    create_parser.add_argument('--bundle')
    create_parser.add_argument('id')

    # Start
    start_parser = subparsers.add_parser('start')
    start_parser.add_argument('id')

    # Kill
    kill_parser = subparsers.add_parser('kill')
    kill_parser.add_argument('id')
    kill_parser.add_argument('signal')

    # Delete
    delete_parser = subparsers.add_parser('delete')
    delete_parser.add_argument('id')

    # State
    state_parser = subparsers.add_parser('state')
    state_parser.add_argument('id')

    # Pause
    pause_parser = subparsers.add_parser('pause')
    pause_parser.add_argument('id')

    # Resume
    resume_parser = subparsers.add_parser('resume')
    resume_parser.add_argument('id')

    # Check for --version flag manually since it might not be a subcommand
    if "--version" in sys.argv:
        print("runc version 1.0.0-mock")
        sys.exit(0)

    args = parser.parse_args()

    if args.command == 'create':
        state = {
            "ociVersion": "1.0.0",
            "id": args.id,
            "pid": 12345,
            "status": "created",
            "bundle": args.bundle,
            "rootfs": os.path.join(args.bundle, "rootfs"),
            "created": "2023-01-01T00:00:00Z"
        }
        save_state(args.id, state)

    elif args.command == 'start':
        state = load_state(args.id)
        if not state:
            print(f"Container {args.id} does not exist", file=sys.stderr)
            sys.exit(1)
        state['status'] = 'running'
        save_state(args.id, state)

    elif args.command == 'kill':
        state = load_state(args.id)
        if not state:
            print(f"Container {args.id} does not exist", file=sys.stderr)
            sys.exit(1)
        
        # simple logic: kill 9 or 15 -> stopped
        sig = int(args.signal)
        if sig in [9, 15]:
            state['status'] = 'stopped'
        save_state(args.id, state)

    elif args.command == 'delete':
        path = get_state_file(args.id)
        if os.path.exists(path):
            os.remove(path)
        else:
            print(f"Container {args.id} does not exist", file=sys.stderr)
            sys.exit(1)

    elif args.command == 'state':
        state = load_state(args.id)
        if not state:
            # Runc typically errors if container not found
            print(f"Container {args.id} does not exist", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(state))

    elif args.command == 'pause':
        state = load_state(args.id)
        if not state:
            sys.exit(1)
        state['status'] = 'paused'
        save_state(args.id, state)

    elif args.command == 'resume':
        state = load_state(args.id)
        if not state:
            sys.exit(1)
        state['status'] = 'running'
        save_state(args.id, state)

if __name__ == '__main__':
    main()
