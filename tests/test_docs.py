"""The documents must not drift from the code: links lead somewhere, shown code is the real code, shown messages come from
real runs, and generated parts are what tools/gen_docs.py writes now."""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from mockkit_terraform import cli, mock

ROOT = Path(__file__).resolve().parent.parent
PAGES = [*sorted(ROOT.glob("*.md")), *sorted((ROOT / "docs").glob("*.md"))]
sys.path.insert(0, str(ROOT / "tools"))
import gen_docs
import measure

try:
    mock.terraform_program()
    missing = False
except FileNotFoundError:
    missing = True
needs_terraform = pytest.mark.skipif(missing, reason="terraform is not installed")


def anchors(page):
    heads = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", page.read_text(), flags=re.S), re.M)
    return {re.sub(r"[^\w\- ]", "", h.strip().lower()).replace(" ", "-") for h in heads}


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_links_and_images_lead_somewhere(page):
    text = page.read_text()
    for t in re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'(?:src|srcset|href)="([^"]+)"', text):
        if t.startswith(("http://", "https://")):
            continue
        path, _, part = t.partition("#")
        target = (page.parent / path).resolve() if path else page
        assert target.exists(), f"broken link {t}"
        if part:
            assert part in anchors(target), f"no heading #{part} in {target.name}"


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_every_code_block_is_closed(page):
    """Also when the text between two blocks was lost: an opening line inside of a block."""
    inside = False
    for n, line in enumerate(page.read_text().splitlines(), 1):
        mark = re.match(r"\s*```(.*)", line)
        if mark:
            assert not (inside and mark[1]), f"line {n}: a new block, but the one before is not closed"
            inside = not inside
    assert not inside


def test_an_empty_block_is_filled_and_the_text_after_it_stays(tmp_path):
    page = tmp_path / "x.md"
    page.write_text("<!-- file: tests/module/provider.tf -->\n```hcl\n```\n\ntext\n\n```bash\nls\n```\n")
    assert gen_docs.filled(page).endswith("}\n```\n\ntext\n\n```bash\nls\n```\n")


@pytest.mark.parametrize("path", list(gen_docs.outputs()), ids=lambda p: p.relative_to(ROOT).as_posix())
def test_generated_parts_are_up_to_date(path):
    assert path.read_text() == gen_docs.outputs()[path], "run: uv run python tools/gen_docs.py"


def test_the_table_of_scores_is_in_the_evidence():
    assert gen_docs.scores() in (ROOT / "docs/evidence.md").read_text()


def test_every_guide_is_in_the_table_of_the_readme():
    readme = (ROOT / "README.md").read_text()
    assert not [p.name for p in PAGES if p.parent.name == "docs" and f"](docs/{p.name})" not in readme]


def test_the_refusals_are_those_of_the_recordings():
    assert [list(r.values()) for r in gen_docs.data("refusals.csv")] == measure.refusals()


def test_the_readme_gives_the_right_numbers():
    readme = (ROOT / "README.md").read_text()
    scores = gen_docs.data("scores.csv")
    assert f"{sum(int(r['flows']) for r in scores)} recorded flows" in readme
    assert f"at least {min(float(r['now']) for r in scores)}%" in readme
    operations = gen_docs.data("operations.csv")
    assert f"{len(operations)} of {len({r['service'] for r in operations})} services" in readme


def test_the_reference_names_everything():
    text = (ROOT / "docs/reference.md").read_text()
    for name in [n for n in vars(mock.AwsMock) if not n.startswith("_")]:
        assert re.search(rf"`{name}[`(]", text), name
    for word in re.findall(r"^mockkit-terraform (\w+)", cli.USAGE, re.M):
        assert f"`mockkit-terraform {word}" in text, word
    for option in set(re.findall(r"--[a-z-]+", cli.USAGE)):
        assert f"| `{option}` |" in text, option
    given = {k for k in mock.AwsMock(port=1).env if k.startswith("AWS_")}
    assert given == set(re.findall(r"`(AWS_[A-Z0-9_]+)`", text))


def test_messages_in_the_guide_are_real():
    guide = (ROOT / "docs/getting-started.md").read_text()
    source = "".join(p.read_text() for p in (ROOT / "src/mockkit_terraform").glob("*.py"))
    for message in ("terraform was not found", "the rule for"):
        assert message in guide and message in source


@needs_terraform
def test_the_example_of_the_readme(tmp_path):
    """It passes, and after the change that the page shows, it fails with the message that the page shows."""
    readme = (ROOT / "README.md").read_text()
    folder = shutil.copytree(ROOT / "examples/files", tmp_path / "e", ignore=shutil.ignore_patterns(".terraform*"))
    init = subprocess.run(
        [mock.terraform_program(), "init", "-input=false"], cwd=folder, capture_output=True, text=True
    )
    assert init.returncode == 0, init.stderr

    def run():
        done = subprocess.run(
            [sys.executable, "-m", "mockkit_terraform.cli", "test", "--fast", "-no-color"],
            cwd=folder,
            capture_output=True,
            text=True,
        )
        return done.returncode, done.stdout + done.stderr

    code, text = run()
    assert code == 0 and text.strip() in readme, text
    old, new = re.search(r"```diff\n-(.*)\n\+(.*)\n```", readme).groups()
    main = (folder / "main.tf").read_text()
    assert old in main
    (folder / "main.tf").write_text(main.replace(old, new))
    code, text = run()
    message = re.search(r"`(api error AccessDenied: [^`]+)`", readme)[1]
    assert code == 1 and message in re.sub(r"\s+", " ", text), text
