#!/usr/bin/env python3
"""Deterministic DAP peer for protocol integration; never launches a process."""
import base64
import json
import sys

sequence = 0
launch = None
log = None
history = []
memory = bytearray(range(256))
selected_thread = 7
counter = '3'
race_command = next((a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--race=')), None)
race_done = False


def emit(message):
    global sequence
    sequence += 1
    message['seq'] = sequence
    data = json.dumps(message, ensure_ascii=False).encode()
    frame = f'Content-Length: {len(data)}\r\n\r\n'.encode() + data
    # Deliberately fragment every frame across header and payload boundaries.
    for part in (frame[:13], frame[13:31], frame[31:]):
        sys.stdout.buffer.write(part)
        sys.stdout.buffer.flush()


def reply(request, body=None, success=True, message=''):
    emit(dict(type='response', request_seq=request['seq'],
              command=request['command'], success=success,
              body=body or {}, message=message))


def event(name, **body):
    emit(dict(type='event', event=name, body=body))


while True:
    headers = {}
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            sys.exit(0)
        if line == b'\r\n':
            break
        key, value = line.decode().strip().split(':', 1)
        headers[key.lower()] = value.strip()
    request = json.loads(sys.stdin.buffer.read(int(headers['content-length'])))
    if request['type'] != 'request':
        continue
    history.append(request)
    command = request['command']
    args = request['arguments']
    if command in ('launch', 'attach'):
        launch = request
        log = args['program']
    if log:
        with open(log, 'w', encoding='utf-8') as out:
            json.dump(history, out)
    if command == race_command and not race_done:
        race_done = True
        event('continued', threadId=selected_thread)
        event('stopped', threadId=selected_thread, reason='external stop')
    if command == 'initialize':
        reply(request, {key: True for key in (
            'supportsConfigurationDoneRequest', 'supportsReadMemoryRequest',
            'supportsWriteMemoryRequest', 'supportsInstructionBreakpoints',
            'supportsDataBreakpoints', 'supportsSteppingGranularity',
            'supportsSetVariable')})
    elif command in ('launch', 'attach'):
        event('initialized')  # Response must wait for configurationDone.
    elif command == 'configurationDone':
        reply(launch)
        event('module', module={'path': log, 'addressRange': '0x70000000 - 0x70001000'})
        event('stopped', threadId=7, reason='entry', description='Stopped · entry')
        reply(request)
    elif command == 'threads':
        reply(request, dict(threads=[dict(id=7, name='main'), dict(id=8, name='worker')]))
    elif command == 'stackTrace':
        selected_thread = args['threadId']
        reply(request, dict(stackFrames=[dict(id=selected_thread * 100 + 1,
              name='fixture_main', instructionPointerReference='0x70000010'),
              dict(id=selected_thread * 100 + 2, name='caller',
                   instructionPointerReference='0x70000020')], totalFrames=2))
    elif command == 'scopes':
        reply(request, dict(scopes=[dict(name='Locals', variablesReference=100),
              dict(name='Registers', variablesReference=200, presentationHint='registers')]))
    elif command == 'variables':
        values = {100: [dict(name='counter', value=counter, type='int', variablesReference=0)],
                  200: [dict(name='General Purpose Registers', value='', variablesReference=210)],
                  210: [dict(name='rax', value='0x0000000000000003', type='uint64_t', variablesReference=0)]}
        reply(request, dict(variables=values.get(args['variablesReference'], [])))
    elif command == 'readMemory':
        count = min(args['count'], len(memory))
        reply(request, dict(address=args['memoryReference'],
                            data=base64.b64encode(memory[:count]).decode()))
    elif command == 'writeMemory':
        data = base64.b64decode(args['data'])
        memory[:len(data)] = data
        reply(request, dict(bytesWritten=len(data)))
    elif command == 'setInstructionBreakpoints':
        reply(request, dict(breakpoints=[dict(id=i + 1, verified=p['instructionReference'] != '0xdead',
                  instructionReference=p['instructionReference']) for i, p in enumerate(args['breakpoints'])]))
    elif command == 'dataBreakpointInfo':
        if args['name'] == '&no_access_hint':
            reply(request, dict(dataId='70000100/4'))
        else:
            reply(request, dict(dataId='70000100/4', accessTypes=['read', 'write', 'readWrite']))
    elif command == 'setDataBreakpoints':
        reply(request, dict(breakpoints=[dict(id=20 + i, verified=True) for i, _ in enumerate(args['breakpoints'])]))
    elif command in ('continue', 'stepIn', 'next', 'stepOut'):
        event('continued', threadId=selected_thread)
        # The stop precedes the response to exercise request/event correlation.
        event('stopped', threadId=selected_thread, reason='breakpoint')
        reply(request)
    elif command == 'pause':
        reply(request)
        event('stopped', threadId=selected_thread, reason='pause')
    elif command == 'evaluate':
        reply(request, dict(result='6', variablesReference=0))
    elif command == 'setVariable':
        counter = args['value']
        reply(request, dict(value=args['value']))
    elif command == 'disconnect':
        reply(request)
        break
    else:
        reply(request, success=False, message='Unsupported test command')
