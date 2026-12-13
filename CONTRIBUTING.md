# Contributing to SecureLens

Start with a small example that reproduces a problem. Open an issue describing your operating system, Python version, expected behavior, actual output and the smallest synthetic input that demonstrates the difference. Use documentation IP ranges and invented account names. Never post production logs, secrets or screenshots of private reports.

## Local checks

Use Python 3.11 or newer. Run the following from the repository root.

    python3 -m unittest -v
    python3 smoke_desktop.py
    python3 securelens.py windows.jsonl --threshold 2 --redact --json

The second command requires Tk and a display. The Windows sample should report one source, two failures and one success. On Windows use py -3 instead of python3.

## Pull requests

1. Branch from main and keep the change focused.
2. Add a regression test with synthetic input. Confirm that redacted exports exclude identifying strings.
3. For report changes, generate a fresh demo with python3 securelens.py -o preview.html. Open it, test both color schemes, search and print preview, then replace docs/demo.html with the checked output.
4. Describe what changed and which checks you ran. Mention any platform you could not test.

## Packaging

The manual Package desktop workflow builds Windows x64 and Apple Silicon installers. It creates a draft only after both jobs succeed. Update the version in the desktop title, installer, workflow and website before packaging a new release. Keep signing keys out of this repository.
