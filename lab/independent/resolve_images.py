"""Resolve immutable image digests from registry metadata. Pulls no layer and installs nothing.

    python lab/independent/resolve_images.py            # print what the registries say now
    python lab/independent/resolve_images.py --check    # compare with manifest.json, exit 1 on any difference
"""
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

MANIFEST = Path(__file__).with_name('manifest.json')
ACCEPT = ', '.join(('application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json',
                    'application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'))
REGISTRIES = {'docker.io': ('https://registry-1.docker.io', 'https://auth.docker.io/token?service=registry.docker.io&scope=repository:{0}:pull'),
              'ghcr.io': ('https://ghcr.io', 'https://ghcr.io/token?service=ghcr.io&scope=repository:{0}:pull')}


def fetch(url, token=None, accept=None):
    request = urllib.request.Request(url, headers={'User-Agent': 'image-metadata-check', **({'Authorization': 'Bearer ' + token} if token else {}),
                                                   **({'Accept': accept} if accept else {})})
    with urllib.request.urlopen(request, timeout=30) as answer:
        return answer.read(5_000_000), dict(answer.headers)


def resolve(reference: str, platform=('linux', 'amd64')) -> dict:
    registry, rest = reference.split('/', 1)
    repository, _, tag = rest.partition(':')
    base, auth = REGISTRIES[registry]
    token = json.loads(fetch(auth.format(urllib.parse.quote(repository, safe='/')))[0])
    token = token.get('token') or token['access_token']
    raw, headers = fetch(f'{base}/v2/{repository}/manifests/{tag or "latest"}', token, ACCEPT)
    document = json.loads(raw)
    index = headers.get('docker-content-digest') or headers.get('Docker-Content-Digest')
    digest = index
    if 'manifests' in document:
        chosen = [item for item in document['manifests'] if (item.get('platform', {}).get('os'), item.get('platform', {}).get('architecture')) == platform]
        digest = chosen[0]['digest']
        document = json.loads(fetch(f'{base}/v2/{repository}/manifests/{digest}', token, ACCEPT)[0])
    config = json.loads(fetch(f'{base}/v2/{repository}/blobs/{document["config"]["digest"]}', token)[0])
    settings = config.get('config', {})
    labels = settings.get('Labels') or {}
    return {'reference': reference, 'index_digest': index, 'platform_digest': digest, 'config_digest': document['config']['digest'],
            'platform': '/'.join(platform), 'created': config.get('created'), 'compressed_mb': round(sum(item['size'] for item in document['layers']) / 1e6, 1),
            'layers': len(document['layers']), 'user': settings.get('User') or 'root', 'ports': sorted(settings.get('ExposedPorts') or {}),
            'labels': {key: value for key, value in sorted(labels.items()) if key.startswith('org.opencontainers.image.') and key.rsplit('.', 1)[-1] in
                       {'source', 'revision', 'version', 'licenses', 'url', 'title', 'vendor'}}}


if __name__ == '__main__':
    pinned = json.loads(MANIFEST.read_text())['images'] if MANIFEST.is_file() else {}
    names = [item['reference'] for item in pinned.values()] or sys.argv[1:]
    found = {name: resolve(name) for name in names}
    if '--check' in sys.argv:
        problems = [f'{key}: {field}' for key, item in pinned.items() for field in ('index_digest', 'platform_digest', 'config_digest')
                    if found[item['reference']][field] != item[field]]
        print('\n'.join(problems) if problems else 'registry still serves the pinned digests')
        sys.exit(bool(problems))
    print(json.dumps(found, indent=1))
