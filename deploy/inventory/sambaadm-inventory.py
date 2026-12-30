#!/usr/bin/env python3
"""Ansible inventory from the read-only sambaadm feed."""
import json
import os
import sys
import urllib.parse
import urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None

if sys.argv[1:] == ['--list']:
    origin = urllib.parse.urlsplit(os.environ['SAMBAADM_ORIGIN'])
    if origin.scheme != 'https' or not origin.hostname or origin.username is not None or origin.path not in ('','/') or origin.query or origin.fragment:
        raise SystemExit('Expected an HTTPS server origin')
    request = urllib.request.Request('https://' + origin.netloc + '/inventory/ansible',
        headers={'Authorization': 'Bearer ' + os.environ['SAMBAADM_ANSIBLE_TOKEN']})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=15) as result:
        print(json.dumps(json.load(result)))
elif len(sys.argv) == 3 and sys.argv[1] == '--host':
    print('{}')
else:
    raise SystemExit('Use --list or --host name')
