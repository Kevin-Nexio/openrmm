"""release-images.sh against stand-ins for `gh` and `docker`."""
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / 'release-images.sh'
COMMIT = 'a' * 40
DIGEST = 'sha256:' + 'b' * 64

GH = '''#!/usr/bin/env bash
echo "gh $*" >> "$CALLS"
case "$1 $2" in
  "run list") printf '%s' "$RUNS" ;;
  "attestation verify") printf '%s' "$BUILT" ;;
esac
'''
DOCKER = '''#!/usr/bin/env bash
echo "docker $*" >> "$CALLS"
printf '%s' "$MANIFEST"
'''


def run_of(status='completed', conclusion='success', branch='v1.2.3'):
    return {'databaseId': 7, 'status': status, 'conclusion': conclusion, 'headBranch': branch}


class ReleaseImages(unittest.TestCase):
    def check(self, runs, built=COMMIT, manifest=None):
        with tempfile.TemporaryDirectory() as root:
            for name, body in (('gh', GH), ('docker', DOCKER)):
                stub = pathlib.Path(root, name)
                stub.write_text(body)
                stub.chmod(0o755)
            calls = pathlib.Path(root, 'calls')
            calls.touch()
            result = subprocess.run(
                ['bash', str(SCRIPT), 'Owner/repo', 'v1.2.3', COMMIT],
                env={
                    'PATH': f"{root}:{os.environ['PATH']}",
                    'CALLS': str(calls),
                    'RUNS': json.dumps(runs),
                    'BUILT': built,
                    'MANIFEST': json.dumps({'digest': DIGEST} if manifest is None else manifest),
                    'WAIT_MINUTES': '0',
                },
                capture_output=True, text=True, timeout=30, check=False)
            return result.returncode, result.stdout, calls.read_text()

    def test_images_ready(self):
        code, out, calls = self.check([run_of(branch='main', conclusion='failure'), run_of()])
        self.assertEqual(code, 0, out)
        for name in ('server', 'frontend'):
            self.assertIn(f'ghcr.io/owner/openrmm-{name}:1.2.3@{DIGEST} is ready', out)
        self.assertEqual(calls.count('images.yml@refs/tags/v1.2.3'), 2)

    def test_not_ready(self):
        for label, kwargs, message in (
            ('build or scan failed', {'runs': [run_of(conclusion='failure')]}, "ended 'failure' (run 7)"),
            ('cancelled', {'runs': [run_of(conclusion='cancelled')]}, "ended 'cancelled'"),
            ('still running', {'runs': [run_of(status='in_progress', conclusion='')]}, 'no finished Container images run'),
            ('only the run of main', {'runs': [run_of(branch='main')]}, 'no finished Container images run'),
            ('no run', {'runs': []}, 'no finished Container images run'),
            ('not in the registry', {'runs': [run_of()], 'manifest': {}}, 'no digest for'),
            ('another commit', {'runs': [run_of()], 'built': 'c' * 40}, 'built from'),
            ('no provenance', {'runs': [run_of()], 'built': ''}, 'built from'),
        ):
            with self.subTest(label):
                code, out, _ = self.check(**kwargs)
                self.assertEqual(code, 1, out)
                self.assertIn(message, out)


if __name__ == '__main__':
    unittest.main()
