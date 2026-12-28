"""Container files, Debian packages, monitoring files and the SANTA gate."""

import io
import json
from pathlib import Path
import re
import tarfile
import tempfile
import unittest

import debian_package
from test_release_policy import load_script, release

ROOT = release.ROOT
gate = load_script("santa-gate")


class ContainerFiles(unittest.TestCase):
    def test_both_images_have_the_same_runtime(self):
        source = (ROOT / "Dockerfile").read_text().split("# --- runtime ---\n")[1]
        archive = (ROOT / "deploy/Dockerfile.release").read_text().split("# --- runtime ---\n")[1]
        self.assertEqual(source.replace("COPY --chmod=0755 --from=build /out/ ", "COPY --chmod=0755 ergo-node ergo-wallet ergo-walletd "), archive)

    def test_base_images_are_pinned_and_match_the_toolchain(self):
        channel = release.tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        self.assertIn(f"FROM rust:{channel}-", (ROOT / "Dockerfile").read_text())
        for path in ("Dockerfile", "deploy/Dockerfile.release"):
            for image in re.findall(r"(?m)^FROM (\S+)", (ROOT / path).read_text()):
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}$")

    def test_compose_and_image_use_only_files_of_the_archive(self):
        archive = set(release.SUPPORT_FILES) | set(release.executable_names("x86_64-unknown-linux-gnu"))
        dockerfile = re.search(r"dockerfile: (\S+)", (ROOT / "deploy/compose.yml").read_text())[1]
        self.assertIn(dockerfile, archive)
        # `docker compose up --build` from a source checkout has to keep compiling the source.
        self.assertIn("cargo build", (ROOT / dockerfile).read_text())
        for sources in re.findall(r"(?m)^COPY --chmod=\d+ (.+) \S+$", (ROOT / "deploy/Dockerfile.release").read_text()):
            self.assertLessEqual(set(sources.split()), archive)

    def test_compose_leaves_limits_to_an_override_file(self):
        # Compose refuses a file that sets pids_limit when an override uses deploy.resources.
        self.assertNotIn("\n    pids_limit:", (ROOT / "deploy/compose.yml").read_text())

    def test_archive_lists_every_deploy_file(self):
        files = {path.relative_to(ROOT).as_posix() for path in (ROOT / "deploy").rglob("*") if path.is_file()}
        # The archive holds deploy/Dockerfile.release as Dockerfile.
        self.assertEqual(files - {"deploy/Dockerfile.release"},
                         {name for name in release.SUPPORT_FILES if name.startswith("deploy/")})


class DebianPackage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def archive(self, *, version="1.2.3", corrupt=False):
        stage = self.root / "stage"
        for name in debian_package.EXECUTABLES:
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            (stage / name).write_bytes(f"{name} GLIBC_2.4 GLIBC_2.34 GLIBC_2.17".encode())
        hashes = {name: {"sha256": release.checksum(stage / name)} for name in debian_package.EXECUTABLES}
        if corrupt:
            (stage / "ergo-node").write_bytes(b"changed GLIBC_2.34")
        for name in ("deploy/ergo-node.service", "deploy/ergo-walletd.service"):
            (stage / name).parent.mkdir(exist_ok=True)
            (stage / name).write_bytes((ROOT / name).read_bytes())
        (stage / "Dockerfile").write_bytes(b"FROM scratch")
        (stage / "config").mkdir()
        (stage / "config/ergo-node.toml").write_bytes((ROOT / "ergo-node/ergo-node.toml").read_bytes())
        release.write_json(stage / "release-info.json", {
            "version": version, "target": "aarch64-unknown-linux-gnu", "executables": hashes})
        path = self.root / "archive.tar.gz"
        release.build_archive(stage, path, "aarch64-unknown-linux-gnu", 1720000000)
        return path

    def member(self, path, member, name):
        with tarfile.open(fileobj=io.BytesIO(debian_package.read_ar(path.read_bytes())[member])) as bundle:
            return bundle.getmember(name), bundle.extractfile(name).read().decode()

    def test_contents_and_control_fields(self):
        path = debian_package.build(self.archive(version="1.2.3-rc.1"), self.root)
        self.assertEqual(path.name, "ergo-node_1.2.3-rc.1_arm64.deb")
        control = self.member(path, "control.tar.xz", "./control")[1]
        for line in ("Version: 1.2.3~rc.1", "Architecture: arm64", "Depends: libc6 (>= 2.34), libgcc-s1"):
            self.assertIn(line + "\n", control)
        # dpkg asks about an edited conffile on every upgrade, so node.toml is not one.
        self.assertEqual(self.member(path, "control.tar.xz", "./conffiles")[1],
                         "/etc/needrestart/conf.d/ergo-node.conf\n")
        template = self.member(path, "data.tar.xz", "./usr/share/ergo-node/node.toml")[1]
        self.assertEqual(template, (ROOT / "ergo-node/ergo-node.toml").read_text())
        self.assertIn("/usr/share/ergo-node/node.toml", self.member(path, "control.tar.xz", "./postinst")[1])
        for name in debian_package.UNITS:
            unit = self.member(path, "data.tar.xz", f"./usr/lib/systemd/system/{name}")[1]
            self.assertIn(f"ExecStart=/usr/bin/{name.removesuffix('.service')} ", unit)
            self.assertNotIn("/usr/local/", unit)
        info, _ = self.member(path, "data.tar.xz", "./usr/bin/ergo-node")
        self.assertEqual((info.mode, info.uid, info.gid, info.mtime), (0o755, 0, 0, 1720000000))
        self.assertEqual(set(debian_package.packaged_executables(path)), set(debian_package.EXECUTABLES))

    def test_same_archive_gives_the_same_package(self):
        archive = self.archive()
        first = debian_package.build(archive, self.root).read_bytes()
        self.assertEqual(debian_package.build(archive, self.root).read_bytes(), first)

    def test_programs_that_need_a_newer_glibc_than_documented_are_rejected(self):
        self.assertEqual(debian_package.required_glibc([b"GLIBC_2.34", b"GLIBC_2.4"]), "2.34")
        # The marker names no version; glibc has it since 2.36.
        for newer in (b"GLIBC_2.35", b"GLIBC_2.38", b"GLIBC_ABI_DT_RELR"):
            with self.subTest(newer=newer), self.assertRaisesRegex(ValueError, "newer than the documented 2.34"):
                debian_package.required_glibc(iter([b"GLIBC_2.34", newer]))

    def test_documents_name_the_glibc_that_the_packages_are_checked_for(self):
        oldest = ".".join(map(str, debian_package.OLDEST_GLIBC))
        for name in ("deployment.md", "release-quickstart.md", "releasing.md"):
            with self.subTest(document=name):
                text = " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())
                self.assertEqual(set(re.findall(r"glibc (?:newer than )?(\d+\.\d+)", text)), {oldest})

    def test_changed_executable_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
            debian_package.build(self.archive(corrupt=True), self.root)


class Monitoring(unittest.TestCase):
    name = re.compile(r"\bergo_(?!node_exporter)[a-z_]+\b")

    def test_documented_and_used_metrics_are_the_exported_ones(self):
        source = (ROOT / "ergo-api/src/server/handlers.rs").read_text(encoding="utf-8")
        exported = dict(re.findall(r"(?m)^# TYPE (ergo_\w+) (\w+)$", source))
        self.assertGreater(len(exported), 40)
        documented = dict(re.findall(r"(?m)^\| `(ergo_\w+)` \| (\w+) \|", (ROOT / "docs/metrics.md").read_text()))
        self.assertEqual(documented, exported)
        for path in ("deploy/prometheus/ergo-node-rules.yml", "deploy/grafana/ergo-node.json"):
            used = set(self.name.findall((ROOT / path).read_text()))
            self.assertLessEqual(used, set(exported), path)

    def test_every_alert_has_a_unit_test(self):
        alerts = re.findall(r"- alert: (\w+)", (ROOT / "deploy/prometheus/ergo-node-rules.yml").read_text())
        tests = (ROOT / "deploy/prometheus/ergo-node-rules.test.yml").read_text()
        for alert in alerts:
            self.assertIn(f"- name: {alert}\n", tests)


    def test_dashboard_shows_a_stopped_node_and_an_unknown_disk_as_no_data(self):
        panels = json.loads((ROOT / "deploy/grafana/ergo-node.json").read_text())["panels"]
        targets = [(panel, target) for panel in panels for target in panel.get("targets", [])]
        self.assertGreater(len(targets), 20)
        for panel, target in targets:
            with self.subTest(panel=panel["title"], type=panel["type"]):
                if panel["type"] == "stat":
                    # A range query would show the last value from before the stop.
                    self.assertEqual((target.get("instant"), target.get("range")), (True, False))
                if "ergo_disk_free_bytes" in target["expr"]:
                    # Both disk metrics are 0 when the node cannot measure the filesystem.
                    self.assertRegex(target["expr"], r" and ergo_disk_total_bytes\{[^}]*\} > 0$")


class SantaGate(unittest.TestCase):
    COSTS, READS = "eval/v6/authored/costs.json", "wire/v6/authored/reads.json"
    LISTED = {"entries": [{"file": COSTS, "reason": "cost of an operation", "answers": {"a": 7}},
                          {"file": READS, "reason": "limit on a size", "answers": {"b": "refused"}}]}
    REDS = [(COSTS, "a", "cost"), (READS, "b", "roundtrip")]
    ANSWERS = {COSTS: {"a": {"cost": 7, "error": None}, "c": {"cost": 7, "error": None}},
               READS: {"b": {"bytes_hex": None, "error": "errored"}}}

    def results(self):
        return {"schema": gate.SCHEMA, "santa": "a" * 40, "scope": {"tiers": sorted(gate.TIERS)},
                "slices": {f"{tier}/v6/authored": {"files": ["one.json"], "red": [], "not_implemented": 0,
                                                    "panicked": 0, "exceeded": 0} for tier in gate.TIERS}}

    def test_default_work_directory_is_outside_the_workspace(self):
        # Cargo refuses to build the runner inside a workspace that does not list it.
        self.assertIn('"${1:-$root/target/santa}"', (ROOT / "scripts/santa.sh").read_text())
        workspace = release.tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
        self.assertIn("target/santa", workspace["exclude"])

    def test_clean_results_pass(self):
        self.assertEqual(gate.grade(self.results(), "a" * 40, {}, {}.get)[1], [])

    def test_every_kind_of_failure_is_reported(self):
        red = {"file": "one.json", "entry": "e", "dim": "value", "expected": 1, "got": 2}
        edits = (lambda r: r["slices"]["eval/v6/authored"]["red"].append(red),
                 lambda r: r["slices"]["eval/v6/authored"].update(panicked=1),
                 lambda r: r["slices"]["eval/v6/authored"].update(not_implemented=1),
                 lambda r: r["slices"]["eval/v6/authored"].update(files=[]),
                 lambda r: r["slices"].pop("eval/v6/authored"),
                 lambda r: r["scope"]["tiers"].remove("eval"),
                 lambda r: r.update(santa="b" * 40), lambda r: r.update(schema="other"))
        for index, edit in enumerate(edits):
            with self.subTest(index=index):
                results = json.loads(json.dumps(self.results()))
                edit(results)
                answers = {"one.json": {"e": {"value": 2, "cost": 1, "error": None}}}
                self.assertNotEqual(gate.grade(results, "a" * 40, {}, answers.get)[1], [])

    def problems(self, reds, answers):
        """The problems with LISTED, the failing entries `reds` (file, entry, dim) and the node's answers."""
        results = self.results()
        for file, entry, dim in reds:
            results["slices"]["/".join(file.split("/")[:3])]["red"].append({"file": file, "entry": entry, "dim": dim})
        return gate.grade(results, "a" * 40, gate.follows(self.LISTED), answers.get)[1]

    def test_listed_entries_with_the_noted_answer_pass(self):
        self.assertEqual(self.problems(self.REDS, self.ANSWERS), [])

    def test_an_entry_that_is_not_listed_fails(self):
        self.assertIn("eval/v6/authored: 1 red", self.problems([*self.REDS, (self.COSTS, "c", "cost")], self.ANSWERS))

    def test_another_answer_than_the_noted_one_fails(self):
        for dim, answer in (("cost", {"cost": 8}), ("value", {"cost": 7}), ("value", {"error": "errored"}),
                            ("panicked", {"error": "panicked"})):
            with self.subTest(dim=dim, answer=answer):
                found = self.problems([(self.COSTS, "a", dim), self.REDS[1]], {**self.ANSWERS, self.COSTS: {"a": answer}})
                self.assertIn("eval/v6/authored: 1 red", found)
        found = self.problems(self.REDS, {**self.ANSWERS, self.READS: {"b": {"bytes_hex": "00"}}})
        self.assertIn("wire/v6/authored: 1 red", found)

    def test_a_listed_entry_that_passes_fails(self):
        self.assertTrue(any("listed in" in problem for problem in self.problems(self.REDS[:1], self.ANSWERS)))

    def test_the_list_names_each_entry_once_with_a_reason(self):
        answers = gate.follows(json.loads(gate.FOLLOWS.read_text(encoding="utf-8")))
        self.assertTrue(all(answer == "refused" or answer > 0 for answer in answers.values()))
        first = self.LISTED["entries"][0]
        for wrong in ([first, first], [{**first, "reason": ""}]):
            with self.assertRaises(ValueError):
                gate.follows({"entries": wrong})


if __name__ == "__main__":
    unittest.main()
