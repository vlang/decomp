#!/usr/bin/env python3
"""Deterministic DAP peer for transport and debugger state regression tests.

The launch/attach response is deliberately held until configurationDone, as
permitted by DAP, so a client that waits in the wrong order times out.
"""
import base64
import json
import sys

pending = None
sequence = 0
transcript = open(sys.argv[1], 'w', encoding='utf-8')
behavior = sys.argv[2] if len(sys.argv) > 2 else ''


def send(message):
    global sequence
    sequence += 1
    body = json.dumps({'seq': sequence, **message}, ensure_ascii=False).encode()
    sys.stdout.buffer.write(f'Content-Length: {len(body)}\r\n\r\n'.encode() + body)
    sys.stdout.buffer.flush()


def response(request, body=None, success=True, message=''):
    send({'type': 'response', 'request_seq': request['seq'],
          'command': request['command'], 'success': success,
          'message': message, 'body': body or {}})


def event(name, body=None):
    send({'type': 'event', 'event': name, 'body': body or {}})


while True:
    headers = {}
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            sys.exit(0)
        if line == b'\r\n':
            break
        key, value = line.decode().split(':', 1)
        headers[key.lower()] = value.strip()
    request = json.loads(sys.stdin.buffer.read(int(headers['content-length'])))
    transcript.write(json.dumps(request) + '\n')
    transcript.flush()
    command, args = request['command'], request.get('arguments', {})
    if command == 'initialize':
        response(request, {name: True for name in [
            'supportsReadMemoryRequest', 'supportsInstructionBreakpoints',
            'supportsDataBreakpoints', 'supportsDataBreakpointBytes',
            'supportsSteppingGranularity', 'supportsConfigurationDoneRequest']})
    elif command in ('launch', 'attach'):
        pending = request
        event('initialized')
    elif command == 'configurationDone':
        # The earlier launch response can arrive while configurationDone is
        # awaiting its reply; the client must retain it without aliasing data.
        response(pending)
        response(request)
        event('module', {'module': {'id': 'program', 'path': pending['arguments']['program'], 'addressRange': '0x5000 - 0x9000'}})
        event('stopped', {'threadId': 17, 'reason': 'entry'})
    elif command == 'threads':
        response(request, {'threads': [{'id': 17, 'name': 'main'}, {'id': 23, 'name': 'worker'}]})
    elif command == 'stackTrace':
        response(request, {'stackFrames': [{'id': 100 + args['threadId'], 'name': 'main',
                                          'instructionPointerReference': '0x5010', 'moduleId': 'program', 'line': 4}]})
    elif command == 'scopes':
        response(request, {'scopes': [{'name': 'Locals', 'variablesReference': 10},
                                     {'name': 'Registers', 'presentationHint': 'registers', 'variablesReference': 20}]})
    elif command == 'variables':
        if behavior == 'races' and args['variablesReference'] == 999:
            event('stopped', {'threadId': 17, 'reason': 'a different stop'})
        values = {
            10: [{'name': 'counter', 'value': '7', 'type': 'int', 'variablesReference': 0}],
            20: [{'name': 'General Purpose Registers', 'value': '', 'variablesReference': 21}],
            21: [{'name': 'rax', 'value': '0x7', 'type': 'uint64_t', 'variablesReference': 0}],
        }
        response(request, {'variables': values.get(args['variablesReference'], [])})
    elif command == 'readMemory':
        if behavior == 'races':
            event('continued', {'threadId': 17})
        response(request, {'address': args['memoryReference'],
                           'data': base64.b64encode(bytes(range(min(args['count'], 16)))).decode()})
    elif command == 'setInstructionBreakpoints':
        if any(item['instructionReference'] == '0xcafe' for item in args['breakpoints']):
            response(request, {'breakpoints': []})
            continue
        response(request, {'breakpoints': [{'verified': item['instructionReference'] != '0xbad',
                                          'message': '' if item['instructionReference'] != '0xbad' else 'not executable'}
                                         for item in args['breakpoints']]})
    elif command == 'dataBreakpointInfo':
        response(request, {'dataId': 'watch:' + args['name'], 'accessTypes': ['read', 'write', 'readWrite']})
    elif command == 'setDataBreakpoints':
        if any(item['dataId'] == 'watch:0xcafe' for item in args['breakpoints']):
            response(request, {'breakpoints': []})
            continue
        response(request, {'breakpoints': [{'verified': True} for _ in args['breakpoints']]})
    elif command in ('next', 'stepIn', 'stepOut', 'continue', 'pause'):
        if behavior == 'races':
            if command == 'stepIn':
                continue  # A mutating request may time out without a response.
            if command == 'continue':
                event('continued', {'threadId': args['threadId']})
            else:
                event('stopped', {'threadId': args['threadId'], 'reason': 'signal'})
            response(request, success=False, message='late control failure')
            continue
        response(request)
        event('stopped', {'threadId': args['threadId'], 'reason': 'step' if command != 'continue' else 'breakpoint'})
    elif command == 'disconnect':
        response(request)
        transcript.close()
        sys.exit(0)
    else:
        response(request, success=False, message='unexpected request ' + command)
