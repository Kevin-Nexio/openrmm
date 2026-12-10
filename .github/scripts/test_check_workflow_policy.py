#!/usr/bin/env python3
"""Tests for check-workflow-policy.py rules 6, 7 and 8, run by CI next to it."""
import importlib.util
import pathlib
import tempfile
import textwrap
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('policy', HERE / 'check-workflow-policy.py')
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

SHA = '0123456789abcdef0123456789abcdef01234567'

HEADER = """\
on:
  push:
    tags: ['v*']
permissions: {}
jobs:
"""

KEY_STEP = f"""\
      - name: Sign
        env:
          RMM_SIGNING_KEY: ${{{{ secrets.RMM_SIGNING_KEY }}}}
        run: ./rmm-sign release/*
"""


def job(name, steps, permissions='contents: read'):
    return f"""\
  {name}:
    runs-on: ubuntu-latest
    permissions:
      {permissions}
    steps:
{steps}"""


def download(**inputs):
    lines = ''.join(f'          {key}: {value}\n' for key, value in inputs.items())
    return f'      - uses: actions/download-artifact@{SHA}\n        with:\n{lines}'


def problems(*jobs, header=HEADER):
    with tempfile.TemporaryDirectory() as root:
        path = pathlib.Path(root) / 'release.yml'
        path.write_text(header + ''.join(jobs))
        return policy.check(path)


class KeyJobActions(unittest.TestCase):
    def test_third_party_action_beside_the_keys(self):
        for action in ('anchore/sbom-action/download-syft', 'softprops/action-gh-release'):
            with self.subTest(action=action):
                found = problems(job('publish', f'      - uses: {action}@{SHA}\n' + KEY_STEP))
                self.assertEqual(len(found), 1)
                self.assertIn(f'publish holds signing key material and runs {action}', found[0])

    def test_github_actions_beside_the_keys(self):
        steps = (f'      - uses: actions/checkout@{SHA}\n'
                 + KEY_STEP
                 + f'      - uses: actions/upload-artifact@{SHA}\n')
        self.assertEqual(problems(job('publish', steps)), [])

    def test_third_party_action_in_a_job_without_keys(self):
        steps = (f'      - uses: anchore/sbom-action/download-syft@{SHA}\n'
                 "      - if: ${{ secrets.RMM_SIGNING_KEY != '' }}\n"
                 '        run: syft dir:release\n')
        self.assertEqual(problems(job('sbom', steps)), [])


class ArtifactsByID(unittest.TestCase):
    def test_by_name_or_pattern_beside_the_keys(self):
        for inputs in ({'name': 'portable-binaries'}, {'pattern': "'*-binaries'"},
                       {'artifact-ids': '1', 'name': 'portable-binaries'}):
            with self.subTest(inputs=inputs):
                found = problems(job('publish', download(path='release', **inputs) + KEY_STEP))
                self.assertEqual(len(found), 1)
                self.assertIn('publish takes an artifact by name or pattern', found[0])

    def test_by_name_where_an_oidc_token_is(self):
        found = problems(job('image', download(name='signed-release'), 'id-token: write'))
        self.assertEqual(len(found), 1)
        self.assertIn('image takes an artifact by name or pattern', found[0])

    def test_oidc_inherited_from_workflow_or_write_all(self):
        top_oidc = "on:\n  push:\n    tags: ['v*']\npermissions:\n  id-token: write\njobs:\n"
        no_perms_job = f'  image:\n    runs-on: ubuntu-latest\n    steps:\n{download(name="signed-release")}'
        self.assertEqual(len(problems(no_perms_job, header=top_oidc)), 1)
        # A job that explicitly restricts its own permissions does not inherit top-level id-token.
        self.assertEqual(problems(job('report', download(name='coverage')), header=top_oidc), [])
        write_all_job = f'  image:\n    runs-on: ubuntu-latest\n    permissions: write-all\n    steps:\n{download(name="signed-release")}'
        self.assertEqual(len(problems(write_all_job)), 1)

    def test_empty_or_misplaced_artifact_ids_rejected(self):
        for bad in ({'artifact-ids': ''}, {'artifact-ids': "''"}, {'artifact-ids': '""'}):
            with self.subTest(bad=bad):
                found = problems(job('image', download(path='release', **bad), 'id-token: write'))
                self.assertEqual(len(found), 1)
        env_only = (f'      - uses: actions/download-artifact@{SHA}\n'
                    '        env:\n'
                    '          artifact-ids: 123\n')
        self.assertEqual(len(problems(job('image', env_only, 'id-token: write'))), 1)

    def test_by_id(self):
        steps = download(**{'artifact-ids': '${{ needs.portable.outputs.artifact-id }}', 'path': 'release'})
        self.assertEqual(problems(job('publish', steps + KEY_STEP)), [])
        self.assertEqual(problems(job('image', steps, 'id-token: write')), [])

    def test_by_name_without_keys_or_oidc(self):
        self.assertEqual(problems(job('report', download(name='coverage'))), [])


DIGEST = '@sha256:' + 'ab' * 32


def run_step(script):
    body = ''.join(f'          {line}\n' for line in textwrap.dedent(script).strip().splitlines())
    return f'      - name: Run\n        run: |\n{body}'


class DockerRunImages(unittest.TestCase):
    def test_tag_without_digest(self):
        cases = {
            'literal': 'docker run --rm aquasec/trivy:0.58.1 image x',
            'variable': "trivy='aquasec/trivy:0.58.1'\ndocker run --rm \"$trivy\" image x",
            'braced variable': 'img=nginx:1.27\ndocker run --rm ${img} nginx -t',
            'after a continuation': 'docker run --rm \\\n  -v "$HOME/c:/c" \\\n  aquasec/trivy:0.58.1 image x',
            'variable the step does not set': 'docker run --rm "$IMAGE"',
            'name with variables': 'docker run --rm "ghcr.io/$OWNER/tool:1"',
        }
        for label, script in cases.items():
            with self.subTest(label):
                found = problems(job('scan', run_step(script)))
                self.assertEqual(len(found), 1, found)
                self.assertIn('scan runs', found[0])
                self.assertIn('pin it by digest', found[0])

    def test_pinned_or_read_from_a_pinned_file(self):
        cases = {
            'literal': f'docker run --rm aquasec/trivy:0.77.0{DIGEST} image x',
            'variable': f"image='nginx:1.27.5-alpine{DIGEST}'\ndocker run --rm \"$image\" nginx -t",
            'command output': 'trivy=$(sed -n "s/^FROM //p" .github/trivy/Dockerfile)\ndocker run "$trivy" image x',
            'option values are not the image': (
                f"image='nginx:1{DIGEST}'\n"
                'docker run --rm --add-host server:127.0.0.1 -e A=b -v "$PWD/a:/b:ro" --name=web "$image" nginx -t'
            ),
            'no docker run': 'docker build -t rmm-server:ci .\ndocker save -o a.tar rmm-server:ci',
        }
        for label, script in cases.items():
            with self.subTest(label):
                self.assertEqual(problems(job('scan', run_step(script))), [])


class RepositoryWorkflows(unittest.TestCase):
    def test_every_rule_holds(self):
        workflows = HERE.parent / 'workflows'
        found = [problem for path in sorted(workflows.glob('*.yml')) for problem in policy.check(path)]
        self.assertEqual(found, [])

    def test_trivy_image_pinned_by_digest(self):
        # ci.yml and images.yml run the image this file names, and refuse it
        # without a digest; Dependabot updates tag and digest together.
        lines = (HERE.parent / 'trivy' / 'Dockerfile').read_text().splitlines()
        refs = [line.split()[1] for line in lines if line.startswith('FROM ')]
        self.assertEqual(len(refs), 1)
        self.assertRegex(refs[0], r'^aquasec/trivy:[0-9][0-9.]*@sha256:[0-9a-f]{64}$')


if __name__ == '__main__':
    unittest.main()
