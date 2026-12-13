"""Bounded HTTP/1 request measurement; no inference from encrypted payloads."""
import re
import time

HTTP_FIELDS = ('http_requests', 'http_get_requests', 'http_unique_methods', 'avg_uri_length', 'max_uri_length')
HTTP_PORTS = {80, 8000, 8008, 8080, 8888}

class HTTPMeasurements:
    def __init__(self):
        self.streams = {}
        self.ssh_sessions = {}

    def confirmed_ssh(self, key, seq, flags, payload):
        if 22 not in (key[1], key[3]):
            return False
        identity = tuple(sorted(((key[0],key[1]),(key[2],key[3]))))
        now = time.monotonic()
        if len(self.ssh_sessions) > 4096:
            self.ssh_sessions = {k:v for k,v in self.ssh_sessions.items() if now-v['seen'] < 120}
            if len(self.ssh_sessions) > 4096:
                self.ssh_sessions.clear()
        state = self.ssh_sessions.setdefault(identity, {'syn': None, 'confirmed': False, 'prefixes': {}, 'seen': now})
        if 'S' in flags and 'A' not in flags and state['syn'] != (key,seq):
            state.update(syn=(key,seq), confirmed=False, prefixes={})
        state['seen'] = now
        if state['confirmed']:
            return True
        if payload:
            stream = state['prefixes'].get(key)
            if stream is None and (payload.startswith(b'SSH-') or b'SSH-'.startswith(payload)):
                stream = {'next': seq, 'data': b''}
                state['prefixes'][key] = stream
            if stream is not None and seq <= stream['next']:
                stream['data'] += payload[max(0,stream['next']-seq):]
                stream['next'] = max(stream['next'],seq+len(payload))
                line = stream['data'].split(b'\r\n',1)
                if len(line) == 2 and re.fullmatch(rb'SSH-(?:2\.0|1\.99)-[^ \r\n]+(?: [^\r\n]*)?',line[0]):
                    state['confirmed'] = True
                if len(stream['data']) > 255:
                    state['prefixes'].pop(key,None)
        return state['confirmed']

    def observe(self, key, seq, flags, payload):
        # These counters describe observable outer HTTP/1 requests, not traffic
        # carried inside an encrypted SSH tunnel. Port 22 alone is not evidence.
        if self.confirmed_ssh(key, seq, flags, payload):
            return [], True, 'not_applicable_confirmed_ssh'
        if key[3] not in HTTP_PORTS:
            if not payload:
                return [], True, 'observed_no_application_payload'
            if key[1] in HTTP_PORTS:
                return [], True, 'http_response_direction'
            return [], False, 'non-HTTP or encrypted TCP application'
        now = time.monotonic()
        if len(self.streams) > 4096:
            self.streams = {k:v for k,v in self.streams.items() if now-v['seen'] < 60}
            if len(self.streams) > 4096:
                self.streams.clear()
        syn = 'S' in flags and 'A' not in flags
        state = self.streams.get(key)
        if syn and (state is None or state['initial_seq'] != seq):
            state = {'next': seq+1, 'initial_seq': seq, 'buffer': b'', 'body': 0, 'valid': True, 'reason': '', 'seen': now}
            self.streams[key] = state
        if state is None:
            state = {'next': seq, 'initial_seq': None, 'buffer': b'', 'body': 0, 'valid': False, 'reason': 'TCP stream started before capture', 'seen': now}
            self.streams[key] = state
        state['seen'] = now
        if not payload:
            return [], True, 'observed_no_application_payload'
        data_seq = seq + int(syn)
        if data_seq > state['next']:
            state['valid'], state['reason'] = False, 'TCP gap or out-of-order segment'
        if not state['valid']:
            return [], False, state['reason']
        overlap = max(0, state['next']-data_seq)
        fresh = payload[overlap:]
        state['next'] = max(state['next'], data_seq+len(payload))
        state['buffer'] += fresh
        if len(state['buffer']) > 262144:
            state.update(valid=False, reason='HTTP buffer limit exceeded', buffer=b'')
            return [], False, state['reason']
        events = []
        while state['buffer']:
            if state['body']:
                consumed = min(state['body'],len(state['buffer']))
                state['buffer'] = state['buffer'][consumed:]
                state['body'] -= consumed
                if state['body']: break
            boundary = state['buffer'].find(b'\r\n\r\n')
            if boundary < 0: break
            header = state['buffer'][:boundary]
            match = re.fullmatch(rb'([A-Z!#$%&\x27*+.^_`|~-]+) ([^\r\n ]+) HTTP/1\.[01]', header.split(b'\r\n',1)[0])
            if not match:
                state.update(valid=False, reason='Unrecognized or encrypted HTTP stream')
                return [], False, state['reason']
            headers = {}
            for line in header.split(b'\r\n')[1:]:
                if b':' not in line:
                    state.update(valid=False, reason='Malformed HTTP header')
                    return [], False, state['reason']
                name,value=line.split(b':',1)
                headers[name.lower().strip()]=value.strip()
            if b'transfer-encoding' in headers or match.group(1) in {b'CONNECT'} or b'upgrade' in headers:
                state.update(valid=False, reason='Unsupported HTTP chunking/tunnel/upgrade')
                return [], False, state['reason']
            try:
                length=int(headers.get(b'content-length',b'0'))
                if length<0: raise ValueError()
            except ValueError:
                state.update(valid=False, reason='Invalid HTTP content length')
                return [], False, state['reason']
            events.append((match.group(1).decode('ascii'),len(match.group(2))))
            state['buffer']=state['buffer'][boundary+4:]
            state['body']=length
        return events, True, ''
