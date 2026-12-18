"""HX API 1.2: the OpenAPI 3.1 description of the HyperX RMM REST API (GET /api/v1/openapi.json, and docs/openapi.json).

Built from the same names the server uses (ENDPOINTS, hxapi.KINDS and STATES), so a new endpoint without a description
fails tests/test_openapi.py. Answers are described loosely (objects with the fields docs/API.md lists): the API adds
fields over time and clients should ignore the ones they do not know.
"""
import json

LIST = {'type': 'object', 'required': ['total', 'offset', 'limit', 'items'],
        'properties': {'total': {'type': 'integer'}, 'offset': {'type': 'integer'}, 'limit': {'type': 'integer'},
                       'items': {'type': 'array', 'items': {'type': 'object'}}}}
PAGING = [{'name': 'limit', 'in': 'query', 'schema': {'type': 'integer', 'minimum': 1, 'maximum': 1000, 'default': 500}},
          {'name': 'offset', 'in': 'query', 'schema': {'type': 'integer', 'minimum': 0, 'default': 0}}]
NAME = {'name': 'name', 'in': 'path', 'required': True, 'description': 'Device name, such as FS01',
        'schema': {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9-]{0,62}$'}}


def _q(name, desc, enum=None, kind='string'):
    s = {'type': kind}
    if enum: s['enum'] = list(enum)
    return {'name': name, 'in': 'query', 'description': desc, 'schema': s}


def _get(summary, desc, params=(), listing=False, tag='Read'):
    return {'get': {'summary': summary, 'description': desc, 'tags': [tag], 'parameters': list(params) + (PAGING if listing else []),
                    'responses': {'200': {'description': 'OK', 'content': {'application/json': {'schema': LIST if listing else {'type': 'object'}}}},
                                  **ERRORS}}}


ERRORS = {'400': {'$ref': '#/components/responses/Error'}, '401': {'$ref': '#/components/responses/Error'},
          '403': {'$ref': '#/components/responses/Error'}, '404': {'$ref': '#/components/responses/Error'},
          '429': {'$ref': '#/components/responses/Error'}}


def spec(version, kinds, states):
    levels = ('low', 'medium', 'high', 'critical')
    paths = {
        '/': _get('This token and the endpoints', 'The token itself (name, access, devices, expiry) and the list of endpoints.'),
        '/openapi.json': _get('This description', 'The OpenAPI 3.1 description of this API.'),
        '/devices': _get('Devices', 'Platform, operating system, online, agent version, last seen, patch status, groups, tags and custom fields.', listing=True),
        '/devices/{name}': _get('One device', 'One device, as in the list.', [NAME]),
        '/devices/{name}/inventory': _get('Software inventory of a device', 'Operating system, hardware, hotfixes and packages.', [NAME]),
        '/devices/{name}/alerts': _get('Open alerts of a device', 'As /alerts, for one device.', [NAME]),
        '/alerts': _get('Open alerts', 'As on the Alerts page, worst and newest first.', [
            _q('level', 'That level and above', ('warning', 'critical')), _q('device', 'One device'),
            _q('acknowledged', 'Only acknowledged (true) or unacknowledged (false)', ('true', 'false')),
            _q('maintenance', 'true includes devices in a maintenance window', ('true', 'false'))]),
        '/clients': _get('Clients', 'Clients with their custom fields, sites and the token\'s devices in each.'),
        '/groups': _get('Device groups', 'Groups with the token\'s devices among their members.'),
        '/vulnerabilities': _get('Open CVE findings', 'Findings with the affected devices and the proposed fix.', [
            _q('host', 'One device'), _q('level', 'That level and above', levels)]),
        '/patches': _get('Patch management', 'Devices with pending and approved updates, the pending updates with their approval, and recent runs.'),
        '/incidents': _get('Sentinel incidents', 'Open incidents and recent incident changes.'),
        '/requests': dict(_get('This token\'s approval requests', 'Newest first.', [_q('state', 'Only this state', states)], listing=True, tag='Approval requests'),
                          post={'summary': 'Ask for an action', 'tags': ['Approval requests'],
                                'description': 'Needs a token with "Read and request approval". The action runs only after a person '
                                               'approves it in HyperX RMM. Answers 202 with the request in state pending.',
                                'requestBody': {'required': True, 'content': {'application/json': {'schema': {'$ref': '#/components/schemas/NewRequest'}}}},
                                'responses': {'202': {'description': 'Waiting for approval', 'content': {'application/json': {'schema': {'$ref': '#/components/schemas/Request'}}}},
                                              '413': {'$ref': '#/components/responses/Error'}, '415': {'$ref': '#/components/responses/Error'}, **ERRORS}}),
        '/requests/{id}': _get('One approval request', 'One of this token\'s requests.', [
            {'name': 'id', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}], tag='Approval requests'),
    }
    return {
        'openapi': '3.1.0',
        'info': {'title': 'HyperX RMM API', 'version': version,
                 'description': 'Read devices, alerts, vulnerabilities and patches, and ask for approved actions. Every call is in the '
                                'audit log. See docs/API.md.',
                 'license': {'name': 'PolyForm Noncommercial 1.0.0', 'identifier': 'PolyForm-Noncommercial-1.0.0'}},
        'servers': [{'url': '/api/v1', 'description': 'This HyperX RMM server'}],
        'security': [{'token': []}],
        'tags': [{'name': 'Read'}, {'name': 'Approval requests'}],
        'paths': paths,
        'components': {
            'securitySchemes': {'token': {'type': 'http', 'scheme': 'bearer', 'description': 'An API token (hxr_...) from Administration › API & webhooks'}},
            'responses': {'Error': {'description': 'Refused', 'content': {'application/json': {'schema': {
                'type': 'object', 'required': ['error'], 'properties': {'error': {'type': 'string'}}}}}}},
            'schemas': {
                'NewRequest': {'type': 'object', 'required': ['kind', 'params'], 'properties': {
                    'kind': {'type': 'string', 'enum': list(kinds)},
                    'params': {'type': 'object', 'description': 'patch.approve: {"ids": [...]}; patch.install: {"hosts": [...], "updates": null or [...], '
                                                                '"reboot": "ring" | "if_required" | "never"}; patch.reboot: {"host": "FS01"}'},
                    'reason': {'type': 'string', 'maxLength': 300}}},
                'Request': {'type': 'object', 'properties': {'id': {'type': 'string'}, 'kind': {'type': 'string', 'enum': list(kinds)},
                                                             'state': {'type': 'string', 'enum': list(states)}, 'hosts': {'type': 'array', 'items': {'type': 'string'}}}},
            }},
    }


def endpoints(s):
    """'GET /api/v1/...' names of a spec, in the server's ENDPOINTS form."""
    out = []
    for p, ops in s['paths'].items():
        for m in ops:
            out.append('%s /api/v1%s' % (m.upper(), p))
    return out


if __name__ == '__main__':
    import os, sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'common'))
    import hxapi
    from hxapi_server import VERSION
    print(json.dumps(spec(VERSION, hxapi.KINDS, hxapi.STATES), indent=1))
