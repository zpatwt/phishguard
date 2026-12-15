"""pytest 入口：复用 validate.py 的校验逻辑。"""
import importlib.util
from pathlib import Path

_VALIDATE_PATH = Path(__file__).resolve().with_name("validate.py")
_spec = importlib.util.spec_from_file_location("shared_validate", _VALIDATE_PATH)
validate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(validate)


def test_shared_contracts():
    assert validate.run_all() is True


def test_schema_validation_blocks_dirty_data():
    rules_pkg = validate.validate_rules()
    validate.validate_alert_example(rules_pkg)
