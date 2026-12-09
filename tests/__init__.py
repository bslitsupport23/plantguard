"""Test-suite. Run:  python -m unittest discover -s tests -t . -v

Environment is isolated before `app` is imported: a throw-away data folder,
and (only on non-Windows machines, where DPAPI does not exist) the insecure
test key protector. On Windows the real DPAPI protector is exercised.
"""
import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="mr-tests-")
os.environ["MR_DATA_DIR"] = os.path.join(_TMP, "data")
os.environ["MR_ALLOW_INSECURE_KEYSTORE"] = "1"
TMP_ROOT = _TMP
