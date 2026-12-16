"""Shared test helpers: import a module from src/ with a temporary rmm.json."""
import importlib, json, os, pathlib, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
for p in ('src/common', 'src/agent-release', 'src/command', 'src/setup', 'installer'):
    sys.path.insert(0, str(ROOT / p))


def load_settings(cfg):
    """(Re)import hxsettings with cfg written to a temporary rmm.json."""
    d = tempfile.mkdtemp()
    path = pathlib.Path(d) / 'rmm.json'
    path.write_text(json.dumps(cfg))
    os.environ['HXRMM_CONFIG'] = str(path)
    for name in ('prepare_payload', 'hxsettings'):
        sys.modules.pop(name, None)
    return importlib.import_module('hxsettings')
