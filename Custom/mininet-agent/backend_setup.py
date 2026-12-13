"""Select the host backend interactively without rewriting credentials."""
import ipaddress
from urllib.parse import urlsplit


def backend_url(value):
    value = value.strip()
    if '://' not in value:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            address = None
        if address is not None and address.version == 6:
            value = '[' + str(address) + ']'
        value = 'http://' + value
    parsed = urlsplit(value)
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
        raise ValueError('Enter a host IP or an http/https backend URL')
    if parsed.username or parsed.password or parsed.path not in {'', '/'} or parsed.query or parsed.fragment:
        raise ValueError('Enter only the backend address, without credentials or an API path')
    host = parsed.hostname
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Support hostnames too, but reject whitespace and ambiguous input.
        if any(not (c.isalnum() or c in '.-') for c in host):
            raise ValueError('Invalid backend hostname')
    else:
        host = '[' + str(address) + ']' if address.version == 6 else str(address)
    port = parsed.port or 8000
    return f'{parsed.scheme}://{host}:{port}'


def select_backend(api, read=input):
    while True:
        entered = read(f'Host system IP or backend URL [{api.base_url}]: ').strip()
        try:
            selected = backend_url(entered or api.base_url)
        except ValueError as error:
            print(f'Invalid backend address: {error}')
            continue
        api.base_url = selected
        api.token = None
        print(f'Connecting to backend: {api.base_url}')
        return selected
