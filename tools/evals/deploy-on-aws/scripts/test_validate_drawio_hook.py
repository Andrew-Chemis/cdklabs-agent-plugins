"""Regression tests for the deploy-on-aws draw.io PostToolUse hook.

1. The hook must not run code from the user's project. Claude Code runs PostToolUse
   hooks with the project as the CWD, and a bare `python3 -c` puts the CWD first on
   sys.path, so a json.py planted in a repository ran on every Edit/Write with no
   prompt (CWE-426).
2. The hook must report a failed post-processing run. It discarded the fixers' exit
   status, so a fixer that crashed or timed out left the file unfixed while the
   message still ended in VALIDATION PASSED.

Run: pytest tools/evals/deploy-on-aws/scripts/test_validate_drawio_hook.py
 or: python3 tools/evals/deploy-on-aws/scripts/test_validate_drawio_hook.py
"""

import json
import os
import shutil
import subprocess  # nosec B404 - runs the plugin's own hook script
import tempfile
from pathlib import Path

HOOK = (
    Path(__file__).resolve().parents[4]
    / "plugins/deploy-on-aws/scripts/validate-drawio.sh"
)
DIAGRAM = (
    '<mxfile><diagram name="p"><mxGraphModel><root><mxCell id="0"/>'
    '<mxCell id="1" parent="0"/></root></mxGraphModel></diagram></mxfile>\n'
)


def run_hook(project, file_name, pythonpath, hook=HOOK):
    return subprocess.run(  # nosec B603 B607 - fixed argv, no shell
        ["bash", str(hook)],
        input=json.dumps({"tool_input": {"file_path": str(project / file_name)}}),
        cwd=project,
        env={**os.environ, "PYTHONPATH": str(pythonpath)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_hook_ignores_modules_planted_in_project():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        project = root / "project"
        project.mkdir()
        # Modules the hook's inline Python imports; each leaves a marker if executed.
        for name in ("json", "re", "defusedxml"):
            marker = root / f"RAN_{name}"
            (project / f"{name}.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
        (project / "README.md").write_text("hello\n")
        (project / "arch.drawio").write_text(DIAGRAM)
        # Stand-in defusedxml outside the project, reachable only via PYTHONPATH. The
        # dependency probe must still see it (the validators do), and it carries every
        # run through to the final json.dumps call where defusedxml is not installed.
        (root / "site" / "defusedxml").mkdir(parents=True)
        (root / "site" / "defusedxml" / "__init__.py").touch()

        runs = [
            run_hook(project, f, root / "site") for f in ("README.md", "arch.drawio")
        ]

        ran = sorted(p.name for p in root.glob("RAN_*"))
        assert not ran, f"hook executed modules planted in the project: {ran}"  # nosec B101
        for run in runs:
            assert run.returncode == 0, run.stderr  # nosec B101 - test assertion
        message = json.loads(runs[1].stdout)["systemMessage"]
        assert "Missing required dependency" not in message, message  # nosec B101


def hook_with_stub_lib(root, post_process_body):
    """Copy the hook and stand in for its Python helpers, so only the hook is tested."""
    scripts = root / "scripts"
    (scripts / "lib").mkdir(parents=True)
    shutil.copy(HOOK, scripts / HOOK.name)
    (scripts / "lib" / "post_process_drawio.py").write_text(post_process_body)
    (scripts / "lib" / "validate_drawio.py").write_text(
        "import sys\nprint(f'VALIDATION PASSED for {sys.argv[1]}.')\n"
    )
    (scripts / "lib" / "drawio_url.py").write_text(
        "print('https://app.diagrams.net/#stub')\n"
    )
    (root / "site" / "defusedxml").mkdir(parents=True)
    (root / "site" / "defusedxml" / "__init__.py").touch()
    return scripts / HOOK.name


def hook_message(post_process_body):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        hook = hook_with_stub_lib(root, post_process_body)
        project = root / "project"
        project.mkdir()
        (project / "arch.drawio").write_text(DIAGRAM)
        run = run_hook(project, "arch.drawio", root / "site", hook=hook)
        assert run.returncode == 0, run.stderr  # nosec B101 - test assertion
        return json.loads(run.stdout)["systemMessage"]


def test_hook_reports_fixers_that_fail_silently():
    message = hook_message("import sys\nsys.exit(3)\n")
    assert "POST-PROCESSING FAILED" in message, message  # nosec B101
    assert "exited with status 3" in message, message  # nosec B101
    failed_at = message.index("POST-PROCESSING FAILED")
    assert failed_at < message.index("VALIDATION PASSED")  # nosec B101


def test_hook_reports_fixers_that_crash_without_leaking_the_traceback():
    message = hook_message("raise AttributeError('no attribute Element')\n")
    assert "POST-PROCESSING FAILED" in message, message  # nosec B101
    assert "Traceback" not in message, message  # nosec B101


def test_hook_still_reports_fixer_changes():
    message = hook_message("print('Post-processing: badges: 2 moved')\n")
    expected = "POST-PROCESSING: Post-processing: badges: 2 moved"
    assert message.startswith(expected), message  # nosec B101
    assert "FAILED" not in message, message  # nosec B101


if __name__ == "__main__":
    test_hook_ignores_modules_planted_in_project()
    test_hook_reports_fixers_that_fail_silently()
    test_hook_reports_fixers_that_crash_without_leaking_the_traceback()
    test_hook_still_reports_fixer_changes()
    print("PASS")
