"""Run the image jobs of release.yml against a stand-in for docker, the registry and GitHub."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
IMAGE, VERSION, SHA = "ghcr.io/owner/ergo-node", "1.2.3", "a" * 40
PROGRAMS = ("ergo-node", "ergo-wallet", "ergo-walletd")
LEGS = {"amd64": "x86_64-unknown-linux-gnu", "arm64": "aarch64-unknown-linux-gnu"}

# Answers for `docker`, `git` and `gh`. STATE holds the registry: tags, images by digest,
# the digests with provenance and the failures a test asks for. Like the real one, every build has a new digest.
STAND_IN = r'''
import hashlib, json, os, pathlib, sys
path = pathlib.Path(os.environ["STATE"]); state = json.loads(path.read_text())
images, tags, args = state["images"], state["tags"], sys.argv[2:]
def fail(text): sys.exit("ERROR: " + text)
def store(image):
    digest = "sha256:" + hashlib.sha256(json.dumps(image, sort_keys=True).encode()).hexdigest()
    images[digest] = image
    return digest
def find(reference):
    if state["down"] in reference.split(":"): fail(f'failed to do request: Head "{reference}": connection refused')
    digest = reference.split("@")[1] if "@" in reference else tags.get(reference)
    if digest not in images: fail(f"{reference}: not found")
    return digest
def option(name): return args[args.index(name) + 1]
if sys.argv[1] == "git": print("".join(f"{commit}\t{ref}\n" for commit, ref in state["refs"]), end="")
elif sys.argv[1] == "gh":
    subject, wanted = args[2], ["--repo", "owner/repo", "--signer-workflow", "owner/repo/.github/workflows/release.yml",
                                "--source-ref", "refs/tags/v1.2.3"]
    if args[:2] != ["attestation", "verify"] or args[3:] != wanted or not os.environ["GH_TOKEN"]: fail(f"unexpected command: {args}")
    if subject.removeprefix("oci://").split("@")[1] not in state["signed"]: fail("no attestations found")
elif args[:3] == ["buildx", "imagetools", "inspect"]:
    digest = find(args[3])
    print(json.dumps({"digest": digest, "manifests": images[digest].get("manifests", [])}))
elif args[:3] == ["buildx", "imagetools", "create"]:
    sources = [find(source) for source in args[5:]]
    tags[option("-t")] = sources[0] if len(sources) == 1 else store({"manifests": [
        {"digest": source, "platform": {"architecture": images[source]["arch"]}} for source in sources]})
elif args[0] == "build":
    state["builds"] += 1
    programs = {file.name: file.read_text() for file in pathlib.Path(args[-1]).iterdir()}
    state["local"][option("-t")] = {"arch": os.environ["ARCH"], "build": state["builds"], "programs": programs}
elif args[0] == "push":
    state["pushed"][args[1]] = store(state["local"][args[1]])
    tags[args[1]] = state["moved"] or state["pushed"][args[1]]
elif args[:2] == ["image", "inspect"]:
    print(json.dumps([{"RepoDigests": ["ghcr.io/owner/other@sha256:other", args[2].rsplit(":", 1)[0] + "@" + state["pushed"][args[2]]]}]))
elif args[0] == "create": print(find(args[1]))
elif args[0] == "cp":
    pathlib.Path(args[2]).mkdir()
    for name, text in images[args[1].removesuffix(":/usr/local/bin")]["programs"].items(): (pathlib.Path(args[2]) / name).write_text(text)
elif args[0] not in ("login", "logout"): fail(f"unexpected command: {args}")
path.write_text(json.dumps(state))
'''


def steps(job):
    """The steps of a job as dictionaries. It reads only the layout that release.yml uses."""
    text = WORKFLOW.read_text(encoding="utf-8")
    body = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  \S|\Z)", text)[1].split("    steps:\n")[1]
    found = []
    for block in re.split(r"(?m)^      - ", body)[1:]:
        block = "        " + block
        step = dict(re.findall(r"(?m)^        ([\w-]+): (.+)$", block))
        for section in ("env", "with"):
            lines = re.search(rf"(?m)^        {section}:\n((?:          .*\n)+)", block)
            step[section] = dict(re.findall(r"(?m)^          ([\w-]+): (.+)$", lines[1])) if lines else {}
        if step.get("run") == "|":
            lines = block.split("        run: |\n")[1].splitlines()
            step["run"] = "\n".join(line[10:] for line in lines if not line.startswith("      #"))
        found.append(step)
    return found


@unittest.skipUnless(shutil.which("bash") and shutil.which("jq"), "needs bash and jq")
class ReleaseImage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state, self.artifacts, self.signings = self.root / "state.json", {}, []
        self.change(images={}, tags={}, signed=[], local={}, pushed={}, builds=0, down="nothing", moved=None, refs=[(SHA, "refs/tags/v1.2.3")])
        (self.root / "bin").mkdir()
        (self.root / "stand-in.py").write_text(STAND_IN, encoding="utf-8")
        for name in ("docker", "git", "gh"):
            command = self.root / "bin" / name
            command.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{self.root}/stand-in.py" {name} "$@"\n', encoding="utf-8")
            command.chmod(0o755)
        self.programs = "first build"

    def change(self, **values):
        state = json.loads(self.state.read_text()) if self.state.exists() else {}
        self.state.write_text(json.dumps({**state, **values}))

    def tag(self, name):
        return json.loads(self.state.read_text())["tags"].get(f"{IMAGE}:{name}")

    def run_job(self, job, arch=""):
        """Run one job as GitHub would; return its output, or raise when a step fails."""
        work = Path(tempfile.mkdtemp(dir=self.root))
        archive = work / f"artifact/public/ergo-{LEGS.get(arch)}.tar.gz"
        archive.parent.mkdir(parents=True)
        with tarfile.open(archive, "w:gz") as bundle:
            for name in PROGRAMS:
                (work / name).write_text(f"{name} {arch} {self.programs}")
                bundle.add(work / name, name)
                (work / name).unlink()
        outputs, log = {}, ""
        def fill(text):
            values = {"matrix.target": LEGS.get(arch), "matrix.arch": arch, "env.IMAGE": IMAGE, "github.token": "token", **outputs}
            return re.sub(r"\$\{\{ ([\w.-]+) \}\}", lambda match: values.get(match[1], ""), text)
        for step in steps(job):
            if "if" in step:
                name, value = re.fullmatch(r"(steps\.\w+\.outputs\.\w+) != '(\w+)'", step["if"]).groups()
                if outputs.get(name, "") == value:
                    continue
            uses, given = step.get("uses", ""), {key: fill(value) for key, value in step["with"].items()}
            if uses.startswith("actions/upload-artifact@"):
                self.artifacts[given["name"]] = (work / given["path"]).read_text()
            elif uses.startswith("actions/download-artifact@") and "pattern" in given:
                (work / given["path"]).mkdir()
                for name, text in self.artifacts.items():
                    (work / given["path"] / name.removeprefix("image-")).write_text(text)
            elif uses.startswith("actions/attest@"):
                self.signings.append(given["subject-digest"])
                self.change(signed=self.signings)
            if "run" not in step:
                continue
            output = work / "output"
            output.write_text("")
            environment = {
                "PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", "STATE": str(self.state),
                "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(work / "summary"), "GITHUB_ACTOR": "owner",
                "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "owner/repo", "IMAGE": IMAGE,
                "VERSION": VERSION, "TAG": f"v{VERSION}", "SHA": SHA, "ARCH": arch,
                **{key: fill(value) for key, value in step["env"].items()}}
            pipefail = ["-o", "pipefail"] if step.get("shell") == "bash" else []
            result = subprocess.run(["bash", "--noprofile", "--norc", "-e", *pipefail, "-c", fill(step["run"])], cwd=work, env=environment,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            log += result.stdout
            if result.returncode:
                raise RuntimeError(log)
            outputs.update((f"steps.{step.get('id')}.outputs.{key}", value)
                           for key, value in (line.split("=", 1) for line in output.read_text().splitlines()))
        return log

    def run_all(self):
        for arch in LEGS:
            self.run_job("image", arch)
        return self.run_job("image-index")

    def assert_stops(self, message, job, arch=""):
        """The job fails with `message`; the published version and the signatures stay."""
        before = self.tag(VERSION), list(self.signings)
        with self.assertRaisesRegex(RuntimeError, message):
            self.run_job(job, arch)
        self.assertEqual((self.tag(VERSION), self.signings), before)

    def test_a_release_publishes_the_signed_image(self):
        self.run_all()
        self.assertEqual(self.signings, [self.tag(VERSION)])
        summary = next(self.root.glob("*/summary")).read_text()
        self.assertIn(f"{IMAGE}:{VERSION}@{self.tag(VERSION)}", summary)

    def test_repeated_jobs_end_well_and_change_nothing(self):
        self.run_all()
        before = self.state.read_text(), list(self.signings)
        self.run_job("image-index")
        self.assertEqual((self.state.read_text(), self.signings), before)
        self.run_job("image", "arm64")
        self.run_job("image-index")
        self.artifacts.clear()  # another run of the workflow
        self.run_all()
        self.assertEqual((self.state.read_text(), self.signings), before)

    def test_a_run_that_stopped_before_publishing_can_build_again(self):
        self.run_job("image", "amd64")
        self.run_all()
        self.assertEqual(self.signings, [self.tag(VERSION)])

    def test_other_programs_never_replace_a_published_version(self):
        self.run_all()
        self.programs = "second build"
        self.assert_stops("already published with another ergo-node", "image", "amd64")

    def test_another_image_never_replaces_a_published_version(self):
        self.run_all()
        state = json.loads(self.state.read_text())
        self.change(tags={**state["tags"], f"{IMAGE}:{VERSION}": self.tag(f"{VERSION}-amd64")})
        self.assert_stops("already published as sha256:", "image-index")

    def test_a_published_image_without_provenance_is_signed_again(self):
        self.run_all()
        self.change(signed=[])
        log = self.run_job("image-index")
        self.assertIn("provenance cannot be shown", log)
        self.assertEqual(self.signings, [self.tag(VERSION)] * 2)
        self.assertEqual(json.loads(self.state.read_text())["signed"][-1], self.tag(VERSION))

    def test_a_published_image_that_this_release_did_not_sign_is_never_used(self):
        self.run_all()
        self.change(signed=[])
        self.artifacts.clear()  # another run of the workflow
        for arch in LEGS:
            self.assert_stops("nothing shows that this release made it", "image", arch)
        self.assertEqual(self.artifacts, {})

    def test_changed_platform_tags_are_not_used(self):
        for arch in LEGS:
            self.run_job("image", arch)
        wanted = [self.tag(f"{VERSION}-{arch}") for arch in LEGS]
        state = json.loads(self.state.read_text())
        self.change(images={**state["images"], "sha256:other": {"arch": "amd64"}},
                    tags={**state["tags"], f"{IMAGE}:{VERSION}-amd64": "sha256:other"})
        self.run_job("image-index")
        published = json.loads(self.state.read_text())["images"][self.tag(VERSION)]
        self.assertEqual([image["digest"] for image in published["manifests"]], wanted)

    def test_an_image_job_records_what_it_pushed(self):
        self.change(images={"sha256:other": {"arch": "amd64"}}, moved="sha256:other")
        self.run_job("image", "amd64")
        pushed = json.loads(self.state.read_text())["pushed"][f"{IMAGE}:{VERSION}-amd64"]
        self.assertEqual(self.artifacts["image-amd64"].strip(), pushed)

    def test_an_unclear_answer_about_the_version_stops_the_run(self):
        for arch in LEGS:
            self.run_job("image", arch)
        self.change(down=VERSION)
        self.assert_stops("cannot tell whether", "image-index")

    def test_a_moved_or_deleted_release_tag_stops_the_run(self):
        for arch in LEGS:
            self.run_job("image", arch)
        for refs in ([("b" * 40, "refs/tags/v1.2.3")], [(SHA, "refs/tags/v1.2.3"), ("b" * 40, "refs/tags/v1.2.3^{}")], []):
            with self.subTest(refs=refs):
                self.change(refs=refs)
                self.assert_stops("not the released commit", "image-index")
        self.change(refs=[("c" * 40, "refs/tags/v1.2.3"), (SHA, "refs/tags/v1.2.3^{}")])
        self.run_job("image-index")
        self.assertEqual(self.signings, [self.tag(VERSION)])


if __name__ == "__main__":
    unittest.main()
