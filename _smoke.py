import tempfile, logging
from pathlib import Path
from datetime import UTC, datetime
logging.basicConfig(level=logging.INFO)
from pillar.intel.cache import IntelCache, Indicator
from pillar_hub.settings import HubSettings
from pillar_hub.builder import Builder
from pillar_hub.qa import QaGate

tmp = Path(tempfile.mkdtemp())
settings = HubSettings(state_dir=tmp/"state", build_root=tmp/"builds", _env_file=None)
settings.ensure_dirs()
cache = IntelCache(settings.resolved_cache_db)
import hashlib, time
vals = [hashlib.sha256(f"sample-{i}".encode()).hexdigest() for i in range(50)]
cache.upsert_many([Indicator(value=v, itype="sha256", source="malwarebazaar", source_ref=f"ref{i}") for i,v in enumerate(vals)])
cache.upsert_many([Indicator(value=f"evil-{i}.example", itype="domain", source="otx", source_ref=f"pulse-{i}") for i in range(5)])
cache.upsert_many([Indicator(value=f"10.0.0.{i}", itype="ipv4", source="urlhaus", source_ref=None) for i in range(3)])
cache.mark_synced("malwarebazaar", 50); cache.mark_synced("otx", 5)
b = Builder(settings, cache)
r = b.build(version=1, channel="stable")
print("snapshot:", r.snapshot_dir.name)
print("parts:", {k: (v.items, v.size) for k,v in r.manifest.parts.items()})
print("sources:", r.manifest.sources)
print("qa:", r.manifest.qa)
print("files:", sorted(p.name for p in r.snapshot_dir.iterdir()))
rep = QaGate(settings).check(r)
print("QA ok:", rep.ok)
for k,v in rep.checks.items(): print("  ", k, "=>", v[:150])
print("corpus:", rep.benign_corpus_files, rep.benign_malicious_verdicts)
print("failures:", rep.failures)
