"""Imported first by every test that scans: point cull at the tests' pack
configuration (tests/fixtures/evidence-pack/cull.toml), so a scan runs the
stub evidence pack and no built-in candidate pack unless a test asks."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, "fixtures", "evidence-pack", "cull.toml")
os.environ["CULL_CONFIG"] = CONFIG
